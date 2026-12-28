/*
 * Networking: a bridge, a virtual cable per container, and NAT.
 *
 *            container A            container B
 *             eth0 10.88.0.2         eth0 10.88.0.3
 *               |  (veth pair)         |
 *   ---------- hullbox0 bridge, 10.88.0.1 ----------
 *                       |
 *            host routing + NAT (nftables)
 *                       |
 *                   the internet
 *
 *  - The bridge `hullbox0` is a virtual switch on the host. It is created the
 *    first time a container needs it.
 *  - Each container gets one end of a veth pair (a virtual cable); the other end
 *    plugs into the bridge. The kernel removes the pair when the container's
 *    network namespace goes away.
 *  - The host routes between the bridge and the outside, and masquerades the
 *    containers' source addresses so replies find their way back.
 *  - Published ports (-p 8080:80) are one row in an nftables map: "tcp 8080 ->
 *    10.88.0.2:80". Adding and removing a container adds and removes its rows,
 *    with no rule numbers to keep track of.
 *  - Isolation. By default a container cannot talk to another container, cannot open
 *    a connection to a service on the host, and cannot use an address that is not its
 *    own. Two more tables do this, again with one row per container (see "isolation"
 *    below); `--link NAME` and `--allow-host` add the rows that open a path.
 *
 * The work is done by `ip`, `nft` and `nsenter`, called directly with fixed
 * arguments, never through a shell.
 */
#include "hullbox.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define TABLE "hullbox"
#define BR_TABLE "hullbox_br"
#define FW_TABLE "hullbox_fw"

static const char *tool(const char *name)
{
	const char *p = find_tool(name);

	return p ? p : NULL;
}

int net_available(char *why, size_t whylen)
{
	static const char *const need[] = { "ip", "nft", "nsenter" };

	for (size_t i = 0; i < sizeof(need) / sizeof(*need); i++)
		if (!tool(need[i])) {
			snprintf(why, whylen, "'%s' is not installed (try: sudo apt install iproute2 nftables)",
				 need[i]);
			return -1;
		}
	return 0;
}

/* ---- one lock for everything that changes shared network state ---- */

static int net_lock(void)
{
	char *path = xasprintf("%s/net.lock", state_root());
	int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);

	free(path);
	if (fd >= 0 && flock(fd, LOCK_EX) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void net_unlock(int fd)
{
	if (fd >= 0)
		close(fd); /* closing releases the lock */
}

/* ---- the bridge and the firewall table ---- */

static int ip_(char *const argv[], const char *input)
{
	return run_tool(tool("ip"), argv, input, true);
}

static int nft_(char *const argv[], const char *input)
{
	return run_tool(tool("nft"), argv, input, true);
}

static const char nft_rules[] =
	"table ip " TABLE " {\n"
	"	map portmap {\n"
	"		type inet_proto . inet_service : ipv4_addr . inet_service\n"
	"	}\n"
	"	chain prerouting {\n"
	"		type nat hook prerouting priority dstnat; policy accept;\n"
	"		iifname != \"" BRIDGE_NAME "\" dnat ip to meta l4proto . th dport map @portmap\n"
	"	}\n"
	"	chain output {\n"
	"		type nat hook output priority -100; policy accept;\n"
	"		ip daddr 127.0.0.0/8 dnat ip to meta l4proto . th dport map @portmap\n"
	"	}\n"
	"	chain postrouting {\n"
	"		type nat hook postrouting priority srcnat; policy accept;\n"
	"		ip saddr 10.88.0.0/24 oifname != \"" BRIDGE_NAME "\" masquerade\n"
	"		ip saddr 127.0.0.0/8 oifname \"" BRIDGE_NAME "\" masquerade\n"
	"	}\n"
	"}\n";

/* ---- isolation ----
 *
 * Frames between two containers never reach the host's IP stack: the bridge switches
 * them, so only a rule in the bridge family sees them. That table does three things.
 *   members   one row per container: its veth name and its address.
 *   prerouting  drops a frame from a container's port if its IP or ARP sender address
 *             is not the one in `members` for that port (so a container cannot claim
 *             the gateway's address, or another container's, and poison ARP caches).
 *   forward   drops every frame that goes from one container port to another, except
 *             between the pairs in `peers` (the rows `--link` adds, in both directions).
 *
 * Traffic from a container to the host itself arrives on the bridge interface and is
 * dealt with by an inet table (IPv4 and IPv6): replies to connections the host started
 * (published ports), ping, and neighbour discovery pass; everything else is dropped
 * unless the container is in `hostok` (`--allow-host`). Traffic going *through* the host
 * to the outside world is not touched. */
static const char br_rules[] =
	"table bridge " BR_TABLE " {\n"
	"	set members {\n"
	"		type ifname . ipv4_addr\n"
	"	}\n"
	"	set peers {\n"
	"		type ipv4_addr . ipv4_addr\n"
	"	}\n"
	"	chain prerouting {\n"
	"		type filter hook prerouting priority -200; policy accept;\n"
	"		iifname \"vh*\" ether type ip iifname . ip saddr != @members drop\n"
	"		iifname \"vh*\" ether type arp arp saddr ip != 0.0.0.0 iifname . arp saddr ip != @members drop\n"
	"	}\n"
	"	chain forward {\n"
	"		type filter hook forward priority -200; policy accept;\n"
	"		ether type ip ip saddr . ip daddr @peers accept\n"
	"		ether type arp arp saddr ip . arp daddr ip @peers accept\n"
	"		iifname \"vh*\" oifname \"vh*\" drop\n"
	"	}\n"
	"}\n";

static const char fw_rules[] =
	"table inet " FW_TABLE " {\n"
	"	set hostok {\n"
	"		type ipv4_addr\n"
	"	}\n"
	"	chain input {\n"
	"		type filter hook input priority filter; policy accept;\n"
	"		iifname \"" BRIDGE_NAME "\" ct state established,related accept\n"
	"		iifname \"" BRIDGE_NAME "\" ip saddr @hostok accept\n"
	"		iifname \"" BRIDGE_NAME "\" icmp type { echo-request, destination-unreachable, time-exceeded } accept\n"
	"		iifname \"" BRIDGE_NAME "\" icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept\n"
	"		iifname \"" BRIDGE_NAME "\" drop\n"
	"	}\n"
	"}\n";

/* Loads a table from a text file unless it is already there. Not from stdin: see below. */
static int ensure_table(const char *family, const char *table, const char *rules, const char *file,
			char *err, size_t errlen)
{
	char *list[] = { "nft", "list", "table", (char *)family, (char *)table, NULL };
	char *path, *load[] = { "nft", "-f", NULL, NULL };
	int bad;

	if (nft_(list, NULL) == 0)
		return 0;
	path = xasprintf("%s/%s", state_root(), file);
	load[2] = path;
	bad = write_file_atomic(path, rules, 0600) < 0 || nft_(load, NULL) != 0;
	free(path);
	if (bad) {
		snprintf(err, errlen, "cannot load the %s isolation rules: %.150s (is the nf_tables %s "
			 "support available?)", family, tool_error[0] ? tool_error : "no message", family);
		return -1;
	}
	return 0;
}

/* Another firewall may drop forwarded packets by default. Docker does: it sets the
 * iptables FORWARD policy to DROP. In nftables a drop in any table wins over an
 * accept in ours, so on such a host containers cannot reach each other or the
 * outside world no matter what Hullbox's own table says. When that policy is in
 * force, allow our bridge's traffic there too. Runs on every start (a Docker
 * restart can reorder the chain) and only adds a rule that is missing. */
static void allow_forwarding(void)
{
	const char *ipt = find_tool("iptables");
	char out[256];
	char *policy[] = { "iptables", "-S", "FORWARD", NULL };
	static const char *const dirs[] = { "-i", "-o" };

	if (!ipt || run_tool_out(ipt, policy, out, sizeof(out)) != 0 || !strstr(out, "-P FORWARD DROP"))
		return;
	for (int i = 0; i < 2; i++) {
		char *check[] = { "iptables", "-C", "FORWARD", (char *)dirs[i], BRIDGE_NAME, "-j", "ACCEPT", NULL };
		char *insert[] = { "iptables", "-I", "FORWARD", "1", (char *)dirs[i], BRIDGE_NAME, "-j", "ACCEPT", NULL };

		if (run_tool(ipt, check, NULL, true) != 0 && run_tool(ipt, insert, NULL, true) != 0)
			warnx_("could not allow forwarding for %s in iptables: %.150s", BRIDGE_NAME,
			       tool_error[0] ? tool_error : "no message");
	}
}

/* Safe to call every time: it only creates what is missing. Caller holds the lock. */
static int ensure_bridge(char *err, size_t errlen)
{
	char *show[] = { "ip", "link", "show", BRIDGE_NAME, NULL };
	char *add[] = { "ip", "link", "add", BRIDGE_NAME, "type", "bridge", NULL };
	char *addr[] = { "ip", "addr", "add", BRIDGE_CIDR, "dev", BRIDGE_NAME, NULL };
	char *up[] = { "ip", "link", "set", BRIDGE_NAME, "up", NULL };
	char *list[] = { "nft", "list", "table", "ip", TABLE, NULL };

	if (ip_(show, NULL) != 0) {
		if (ip_(add, NULL) != 0) {
			snprintf(err, errlen, "cannot create the bridge (is the 'bridge' kernel module available?)");
			return -1;
		}
		if (ip_(addr, NULL) != 0 || ip_(up, NULL) != 0) {
			snprintf(err, errlen, "cannot configure the bridge");
			return -1;
		}
	}
	/* Containers' traffic must be routed, and 127.x traffic must be allowed to
	 * leave towards the bridge (that is how `curl localhost:PORT` reaches a
	 * published port). Both are system-wide settings; they stay on. */
	write_file("/proc/sys/net/ipv4/ip_forward", "1");
	write_file("/proc/sys/net/ipv4/conf/" BRIDGE_NAME "/route_localnet", "1");

	/* Loaded from a file, not from stdin: `nft -f -` opens /dev/stdin, which a
	 * minimal system may not have. */
	if (nft_(list, NULL) != 0) {
		char *rules_path = xasprintf("%s/nft-rules", state_root());
		char *load[] = { "nft", "-f", rules_path, NULL };
		int bad = write_file_atomic(rules_path, nft_rules, 0600) < 0 || nft_(load, NULL) != 0;

		free(rules_path);

		if (bad) {
			snprintf(err, errlen, "cannot load the firewall rules: %.150s (is nf_tables available?)",
				 tool_error[0] ? tool_error : "no message");
			return -1;
		}
	}
	if (ensure_table("bridge", BR_TABLE, br_rules, "nft-br-rules", err, errlen) < 0 ||
	    ensure_table("inet", FW_TABLE, fw_rules, "nft-fw-rules", err, errlen) < 0)
		return -1; /* no isolation, no container: never start one that is open by accident */
	allow_forwarding();
	return 0;
}

/* ---- the rows that belong to one container ---- */

/* Removes every `--link` pair that mentions this address. nft cannot delete by half a
 * key, so read the set back; its elements print as "a . b, c . d". Also run when an
 * address is handed out again, in case a container that died without cleaning up left
 * a pair behind: a new owner of the address must not inherit its access. */
static void purge_peers(const char *ip)
{
	static char out[65536];
	char *list[] = { "nft", "list", "set", "bridge", BR_TABLE, "peers", NULL };
	char *p, *end, *save = NULL;

	if (run_tool_out(tool("nft"), list, out, sizeof(out)) != 0)
		return;
	p = strstr(out, "elements = {");
	if (!p || !(p = strchr(p, '{')) || !(end = strchr(p, '}')))
		return;
	*end = '\0';
	for (char *item = strtok_r(p + 1, ",", &save); item; item = strtok_r(NULL, ",", &save)) {
		char a[16], b[16], elem[64];
		char *rm[] = { "nft", "delete", "element", "bridge", BR_TABLE, "peers", elem, NULL };

		if (sscanf(item, " %15[0-9.] . %15[0-9.]", a, b) != 2 || (strcmp(a, ip) && strcmp(b, ip)))
			continue;
		snprintf(elem, sizeof(elem), "{ %s . %s }", a, b);
		nft_(rm, NULL);
	}
}

static void policy_remove(const char *ifname, const char *ip)
{
	char elem[64], ipelem[32];
	char *rm_member[] = { "nft", "delete", "element", "bridge", BR_TABLE, "members", elem, NULL };
	char *rm_host[] = { "nft", "delete", "element", "inet", FW_TABLE, "hostok", ipelem, NULL };

	snprintf(elem, sizeof(elem), "{ \"%s\" . %s }", ifname, ip);
	snprintf(ipelem, sizeof(ipelem), "{ %s }", ip);
	nft_(rm_member, NULL);
	nft_(rm_host, NULL);
	purge_peers(ip);
}

/* The rows have to exist before the cable is plugged in, or the container's first
 * packets would be dropped as spoofed. */
static int policy_add(struct meta *m, const char *ifname, const struct run_opts *o)
{
	char elem[64], ipelem[32];
	char *add_member[] = { "nft", "add", "element", "bridge", BR_TABLE, "members", elem, NULL };
	char *add_host[] = { "nft", "add", "element", "inet", FW_TABLE, "hostok", ipelem, NULL };

	purge_peers(m->ip); /* rows left by an earlier owner of this address */
	snprintf(elem, sizeof(elem), "{ \"%s\" . %s }", ifname, m->ip);
	if (nft_(add_member, NULL) != 0)
		goto fail;
	if (o->allow_host) {
		snprintf(ipelem, sizeof(ipelem), "{ %s }", m->ip);
		if (nft_(add_host, NULL) != 0)
			goto fail;
	}
	for (int i = 0; i < o->nlinks; i++) {
		char pair[64];
		char *add[] = { "nft", "add", "element", "bridge", BR_TABLE, "peers", pair, NULL };

		snprintf(pair, sizeof(pair), "{ %s . %s, %s . %s }", m->ip, o->link_ip[i], o->link_ip[i], m->ip);
		if (nft_(add, NULL) != 0)
			goto fail;
	}
	return 0;
fail:
	snprintf(m->error, sizeof(m->error), "cannot set up the container's firewall rows: %.150s",
		 tool_error[0] ? tool_error : "no message");
	policy_remove(ifname, m->ip);
	return -1;
}

/* ---- addresses ---- */

int net_alloc_ip(const char *id, char out[16])
{
	struct meta *all, self;
	bool used[256] = { false };
	int lock = net_lock(), n, pick = -1;

	if (lock < 0)
		return -1;
	n = meta_list(&all);
	for (int i = 0; i < n; i++) {
		int last;

		if (!all[i].ip[0] || !strcmp(all[i].id, id))
			continue;
		if (strcmp(all[i].status, "running") && strcmp(all[i].status, "created"))
			continue; /* an exited container no longer holds its address */
		if (sscanf(all[i].ip, BRIDGE_PREFIX "%d", &last) == 1 && last >= 0 && last < 256)
			used[last] = true;
	}
	free(all);
	for (int host = 2; host < 255; host++)
		if (!used[host]) {
			pick = host;
			break;
		}
	if (pick < 0) {
		net_unlock(lock);
		return -1;
	}
	snprintf(out, 16, BRIDGE_PREFIX "%d", pick);
	/* Record it before letting go of the lock, so nobody else picks it. */
	if (meta_load(id, &self) == 0) {
		snprintf(self.ip, sizeof(self.ip), "%s", out);
		meta_save(&self);
	}
	net_unlock(lock);
	return 0;
}

/* ---- attaching a container ---- */

static void veth_names(const char *id, char host[16], char peer[16])
{
	snprintf(host, 16, "vh%.8s", id);
	snprintf(peer, 16, "vc%.8s", id);
}

int net_attach(struct meta *m, pid_t init_pid, const struct run_opts *o)
{
	const struct portmap *ports = o->ports;
	int nports = o->nports;
	char host[16], peer[16], pidstr[16], err[sizeof(m->error)] = "", script[512];
	int lock, added = 0;

	veth_names(m->id, host, peer);
	snprintf(pidstr, sizeof(pidstr), "%d", init_pid);

	lock = net_lock();
	if (lock < 0) {
		snprintf(m->error, sizeof(m->error), "cannot lock the network state");
		return -1;
	}
	if (ensure_bridge(err, sizeof(err)) < 0) {
		net_unlock(lock);
		snprintf(m->error, sizeof(m->error), "%s", err);
		return -1;
	}
	if (policy_add(m, host, o) < 0) {
		net_unlock(lock);
		return -1;
	}
	net_unlock(lock);

	{
		char *add[] = { "ip", "link", "add", host, "type", "veth", "peer", "name", peer, NULL };
		char *master[] = { "ip", "link", "set", host, "master", BRIDGE_NAME, NULL };
		char *up[] = { "ip", "link", "set", host, "up", NULL };
		char *move[] = { "ip", "link", "set", peer, "netns", pidstr, NULL };

		if (ip_(add, NULL) != 0 || ip_(master, NULL) != 0 || ip_(up, NULL) != 0 ||
		    ip_(move, NULL) != 0) {
			snprintf(m->error, sizeof(m->error), "cannot create the virtual network cable: %.150s",
				 tool_error[0] ? tool_error : "no message");
			goto undo;
		}
	}

	/* Configure the inside of the container's network namespace. */
	snprintf(script, sizeof(script),
		 "link set %s name eth0\n"
		 "link set eth0 up\n"
		 "addr add %s/24 dev eth0\n"
		 "route add default via 10.88.0.1\n",
		 peer, m->ip);
	{
		char *argv[] = { "nsenter", "-t", pidstr, "-n", "--", (char *)tool("ip"), "-batch", "-", NULL };

		if (run_tool(tool("nsenter"), argv, script, true) != 0) {
			snprintf(m->error, sizeof(m->error), "cannot configure eth0 inside the container: %.150s",
				 tool_error[0] ? tool_error : "no message");
			goto undo;
		}
	}

	for (int i = 0; i < nports; i++) {
		char elem[128], hp[16];
		char *add[] = { "nft", "add", "element", "ip", TABLE, "portmap", elem, NULL };

		snprintf(elem, sizeof(elem), "{ tcp . %d : %s . %d }", ports[i].host, m->ip, ports[i].ctr);
		snprintf(hp, sizeof(hp), "%d", ports[i].host);
		if (nft_(add, NULL) != 0) {
			snprintf(m->error, sizeof(m->error),
				 "cannot publish port %d (already published by another container?)",
				 ports[i].host);
			goto undo;
		}
		added++;
	}
	return 0;

undo:
	{
		char *del[] = { "ip", "link", "del", host, NULL };

		ip_(del, NULL);
	}
	policy_remove(host, m->ip);
	for (int i = 0; i < added; i++) {
		char elem[128];
		char *rm[] = { "nft", "delete", "element", "ip", TABLE, "portmap", elem, NULL };

		snprintf(elem, sizeof(elem), "{ tcp . %d : %s . %d }", ports[i].host, m->ip, ports[i].ctr);
		nft_(rm, NULL);
	}
	return -1;
}

/* Removes what lives outside the container's namespace. Safe to call twice. */
void net_detach(const struct meta *m)
{
	char host[16], peer[16];

	if (m->net != NET_BRIDGE || !tool("ip") || !tool("nft"))
		return;
	veth_names(m->id, host, peer);
	if (m->ports[0] && m->ip[0]) {
		char *copy = xstrdup(m->ports), *save = NULL;

		for (char *item = strtok_r(copy, ",", &save); item; item = strtok_r(NULL, ",", &save)) {
			int h, c;
			char elem[128];
			char *rm[] = { "nft", "delete", "element", "ip", TABLE, "portmap", elem, NULL };

			if (parse_port(item, &h, &c) < 0)
				continue;
			snprintf(elem, sizeof(elem), "{ tcp . %d : %s . %d }", h, m->ip, c);
			nft_(rm, NULL);
		}
		free(copy);
	}
	{
		char *del[] = { "ip", "link", "del", host, NULL };

		ip_(del, NULL);
	}
	if (m->ip[0])
		policy_remove(host, m->ip);
}
