#ifndef CONTAINER_H
#define CONTAINER_H

#include "hullbox.h"

/* Creates the container's first process in new namespaces (and, if cgroup_fd is
 * not -1, directly inside that cgroup). Returns its pid in the parent. */
pid_t container_clone(const struct launch *l, int cgroup_fd);

#endif
