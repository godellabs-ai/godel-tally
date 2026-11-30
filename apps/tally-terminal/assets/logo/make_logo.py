"""Convert the rasterized Gödel Tally logo into half-block terminal art.

usage: convert.py <png> <out_prefix>
Writes <out_prefix>-{dark,light}-{W}.ansi (truecolor) and <out_prefix>-{W}.txt (plain)
"""
import sys
from PIL import Image

DARK = (0x11, 0x13, 0x22)      # "gödel" colour in the light-theme SVG
PURPLE = (0x67, 0x4A, 0xF4)    # "tally" + umlaut dots
LIGHT_FOR_DARK_TERM = (0xEE, 0xEE, 0xF6)

png, prefix = sys.argv[1], sys.argv[2]
src = Image.open(png).convert("RGBA")
src = src.crop(src.getchannel("A").getbbox())


def remap(c, on_dark_terminal):
    """Colours lie on the segment DARK..PURPLE after resampling; move DARK end if needed."""
    if not on_dark_terminal:
        return c
    dx = [p - d for p, d in zip(PURPLE, DARK)]
    n = sum(v * v for v in dx)
    t = sum((ci - di) * v for ci, di, v in zip(c, DARK, dx)) / n
    t = max(0.0, min(1.0, t))
    return tuple(round(l + (p - l) * t) for l, p in zip(LIGHT_FOR_DARK_TERM, PURPLE))


def render(width, on_dark_terminal):
    # half blocks: 1 col = 1 px wide, 1 row = 2 px tall
    h_px = round(src.height * width / src.width)
    h_px += h_px % 2
    im = src.resize((width, h_px), Image.LANCZOS)
    px = im.load()
    rows = []
    for y in range(0, h_px, 2):
        line, last = "", None
        for x in range(width):
            top, bot = px[x, y], px[x, y + 1]
            ta, ba = top[3] >= 110, bot[3] >= 110
            tc = remap(top[:3], on_dark_terminal)
            bc = remap(bot[:3], on_dark_terminal)
            if ta and ba:
                ch, fg, bg = "▀", tc, bc
            elif ta:
                ch, fg, bg = "▀", tc, None
            elif ba:
                ch, fg, bg = "▄", bc, None
            else:
                ch, fg, bg = " ", None, None
            state = (fg, bg)
            if state != last:
                esc = "\x1b[0m"
                if fg:
                    esc += "\x1b[38;2;%d;%d;%dm" % fg
                if bg:
                    esc += "\x1b[48;2;%d;%d;%dm" % bg
                line += esc
                last = state
            line += ch
        rows.append(line + "\x1b[0m")
    return rows


def plain(width):
    h_px = round(src.height * width / src.width)
    h_px += h_px % 2
    im = src.resize((width, h_px), Image.LANCZOS)
    px = im.load()
    out = []
    for y in range(0, h_px, 2):
        s = ""
        for x in range(width):
            ta, ba = px[x, y][3] >= 110, px[x, y + 1][3] >= 110
            s += "█" if ta and ba else "▀" if ta else "▄" if ba else " "
        out.append(s.rstrip())
    return out


for w in (60, 80, 100):
    for name, dark in (("dark", True), ("light", False)):
        rows = render(w, dark)
        with open(f"{prefix}-{name}-{w}.ansi", "w") as f:
            f.write("\n".join(rows) + "\n")
    with open(f"{prefix}-{w}.txt", "w") as f:
        f.write("\n".join(plain(w)) + "\n")
    print(w, "cols x", len(plain(w)), "rows")
