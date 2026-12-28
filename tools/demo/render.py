#!/usr/bin/env python3
"""Renders an asciicast (v2) file made by record.py to an mp4 and an animated gif.

    pip install pyte pillow
    python3 tools/demo/render.py demo.cast demo.mp4 demo.gif

A small terminal emulator (pyte) replays the recorded output; Pillow draws each frame;
ffmpeg encodes. Waits longer than --max-gap seconds are shortened so the clip stays
short; nothing else is changed.
"""
import argparse, json, os, shutil, subprocess, sys, tempfile
import pyte
from PIL import Image, ImageDraw, ImageFont

p = argparse.ArgumentParser()
p.add_argument("cast")
p.add_argument("mp4")
p.add_argument("gif")
p.add_argument("--fps", type=int, default=15)
p.add_argument("--max-gap", type=float, default=1.0)
p.add_argument("--font-size", type=int, default=17)
p.add_argument("--gif-width", type=int, default=800)
p.add_argument("--text", help="also write the final plain-text transcript here")
a = p.parse_args()


def inside_cwd(path):
    """The files this tool reads and writes are the repository's own: refuse any other place."""
    full = os.path.realpath(path)
    root = os.path.realpath(os.getcwd())
    if full != root and not full.startswith(root + os.sep):
        sys.exit("refusing a path outside the current directory: %s" % path)
    return full


a.cast, a.mp4, a.gif = inside_cwd(a.cast), inside_cwd(a.mp4), inside_cwd(a.gif)
if a.text:
    a.text = inside_cwd(a.text)

lines = open(a.cast).read().splitlines()
head = json.loads(lines[0])
events = [json.loads(l) for l in lines[1:]]
cols, rows = head["width"], head["height"]

fontpath = next(f for f in ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                            "/usr/share/fonts/dejavu/DejaVuSansMono.ttf") if os.path.exists(f))
boldpath = fontpath.replace("Mono.ttf", "Mono-Bold.ttf")
font = ImageFont.truetype(fontpath, a.font_size)
bold = ImageFont.truetype(boldpath, a.font_size) if os.path.exists(boldpath) else font
cw = int(round(font.getlength("M")))
ch = int(a.font_size * 1.3)
pad, bar = 18, 38
W = cols * cw + 2 * pad
H = rows * ch + 2 * pad + bar
W += W % 2
H += H % 2

BG, FG = (24, 26, 31), (214, 218, 224)
names = {"black": (40, 42, 48), "red": (240, 98, 98), "green": (110, 207, 120), "brown": (232, 196, 100),
         "blue": (100, 160, 245), "magenta": (200, 130, 230), "cyan": (96, 205, 215), "white": (214, 218, 224),
         "default": None}

def colour(c, default):
    if c in names:
        return names[c] or default
    if len(c) == 6:
        try:
            return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))
        except ValueError:
            pass
    return default

screen = pyte.Screen(cols, rows)
stream = pyte.Stream(screen)

title = head.get("title", "Hullbox")
meta = head.get("hullbox", {})
sub = "kernel %s" % meta.get("kernel", "")
if meta.get("run"):
    sub += "  |  GitHub Actions run %s" % meta["run"]
if meta.get("commit"):
    sub += "  |  commit %s" % meta["commit"][:7]
tfont = ImageFont.truetype(fontpath, 14)

def draw():
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, bar], fill=(33, 36, 43))
    for i, c in enumerate(((255, 96, 92), (255, 189, 68), (0, 202, 78))):
        d.ellipse([pad + i * 22, 12, pad + i * 22 + 13, 25], fill=c)
    d.text((pad + 78, 10), title if len(title) < 70 else title[:70], font=tfont, fill=(190, 195, 205))
    d.text((W - pad - tfont.getlength(sub), 10), sub, font=tfont, fill=(120, 126, 138))
    for y in range(rows):
        line = screen.buffer[y]
        x = 0
        while x < cols:
            c = line[x]
            bg = colour(c.bg, BG)
            if c.reverse:
                bg = colour(c.fg, FG)
            if bg != BG:
                d.rectangle([pad + x * cw, bar + pad + y * ch, pad + (x + 1) * cw, bar + pad + (y + 1) * ch], fill=bg)
            if c.data.strip():
                fg = colour(c.fg, FG)
                if c.reverse:
                    fg = BG
                d.text((pad + x * cw, bar + pad + y * ch + 1), c.data, font=bold if c.bold else font, fill=fg)
            x += 1
    cx, cy = screen.cursor.x, screen.cursor.y
    d.rectangle([pad + cx * cw, bar + pad + cy * ch + 2, pad + (cx + 1) * cw - 2, bar + pad + (cy + 1) * ch - 2], outline=(150, 156, 168))
    return img

if a.text:
    tall = pyte.Screen(cols, 400)
    ts = pyte.Stream(tall)
    for _, _, data in events:
        ts.feed(data)
    # a.text was checked by inside_cwd(): it is a path inside the checkout.
    with open(a.text, "w") as f:  # NOSONAR
        f.write("\n".join(r.rstrip() for r in tall.display).rstrip() + "\n")

tmp = tempfile.mkdtemp(prefix="hbdemo-")
frames = []            # (path, duration)
dt = 1.0 / a.fps
clock = 0.0            # compressed time
i = 0
last_t = 0.0
state = None
n = 0
# Walk compressed time in ticks; feed every event that happened before the tick.
times = []
prev = 0.0
shift = 0.0
for t, _, _ in events:
    gap = t - prev
    if gap > a.max_gap:
        shift += gap - a.max_gap
    times.append(t - shift)
    prev = t
end = times[-1] + 2.0
tick = 0.0
while tick <= end:
    changed = False
    while i < len(events) and times[i] <= tick:
        stream.feed(events[i][2])
        i += 1
        changed = True
    if changed or state is None:
        path = os.path.join(tmp, "f%05d.png" % n)
        draw().save(path)
        frames.append([path, dt])
        state = path
        n += 1
    else:
        frames[-1][1] += dt
    tick += dt

frames[-1][1] += 2.5   # hold the last frame
lst = os.path.join(tmp, "list.txt")
with open(lst, "w") as f:
    for path, d in frames:
        f.write("file '%s'\nduration %.4f\n" % (path, d))
    f.write("file '%s'\n" % frames[-1][0])
total = sum(d for _, d in frames)
print("%d distinct frames, %.1f s, %dx%d" % (len(frames), total, W, H))

subprocess.check_call(["ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", lst, "-vf",
                       "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "veryfast", "-crf", "20",
                       "-movflags", "+faststart", os.path.join(tmp, "out.mp4")])
pal = os.path.join(tmp, "pal.png")
vf = "fps=12,scale=%d:-1:flags=lanczos" % a.gif_width
subprocess.check_call(["ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", lst, "-vf",
                       vf + ",palettegen=max_colors=96:stats_mode=diff", pal])
subprocess.check_call(["ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", lst, "-i", pal,
                       "-lavfi", vf + "[x];[x][1:v]paletteuse=dither=none:diff_mode=rectangle", os.path.join(tmp, "out.gif")])
# ffmpeg wrote to fixed names in a temporary directory; the checked destinations are
# only copied to, never passed to a command.
shutil.copyfile(os.path.join(tmp, "out.mp4"), a.mp4)  # NOSONAR
shutil.copyfile(os.path.join(tmp, "out.gif"), a.gif)  # NOSONAR
print("wrote", a.mp4, a.gif)
