import math
import os
import random
import re
import shutil
import sys
import time

# A с замочной скважиной, P с прицелом, T-клинки
ART = {
"A": ["......##......",".....####.....","....######....","...###..###...","..###....###..","..###.##.###..",
      ".###..##..###.",".############.",".############.","####......####","####......####","####......####","####......####","####......####"],
"P": ["###########...","#############.","##############","####......####","####..##..####","####.####.####",
      "####..##..####","####......####","#############.","###########...","####..........","####..........","###...........","##............"],
"T": ["##############","##############",".############.",".....####.....",".....####.....",".....#..#.....",
      ".....#..#.....",".....#..#.....",".....#..#.....",".....####.....",".....####.....",".....####.....","......##......","......##......"],
}
PAD, W, H = 4, 72, 14
INNER, ROWS, REST = W + 2, (H + 2) // 2, 44
STOPS = [(255, 214, 140), (255, 96, 48), (232, 16, 48), (120, 0, 40)]
WHITE, HOT = (255, 248, 235), (255, 190, 70)
GLYPHS = "01ABCDEF<>/\\|#$%&*+=?"
TITLE = "▰▰▰  AUTOMATED PENETRATION TESTING TOOLKIT  ▰▰▰"
STAGES = "RECON  ◆  SCAN  ◆  EXPLOIT  ◆  REPORT"
NOTICE = "⚠ authorized targets only"
RESET = "\033[0m"
ANSI = re.compile(r"\033\[[0-9;]*m")


THEMES = {
    "crimson": lambda r, g, b: (r, g, b),
    "toxic": lambda r, g, b: (g, r, b),
    "ice": lambda r, g, b: (b, g, r),
    "gold": lambda r, g, b: (r, max(g, r * 7 // 10), b // 2) if r > g else (r, g, b),
}
RGB = re.compile(r"([34]8;2;)(\d+);(\d+);(\d+)")


def recolor(text, theme):
    f = THEMES[theme]
    return RGB.sub(lambda m: m[1] + ";".join(map(str, f(int(m[2]), int(m[3]), int(m[4])))), text)


def pick(theme):
    return theme if theme in THEMES else random.choice(list(THEMES)) if theme == "random" else "crimson"


def mix(a, b, f):
    f = min(max(f, 0), 1)
    return tuple(round(x + (y - x) * f) for x, y in zip(a, b))


def fg(c):
    return f"\033[38;2;{c[0]};{c[1]};{c[2]}m"


def paint(text, color):
    return fg(color) + text + RESET


def pixels(shine=REST, heat=0, lock=(90, 255, 140), aim=0.0, glint=None):
    """Пиксели логотипа: выдавливание, металл, грани, блик, раскалённая кромка."""
    solid = {(PAD + n * 16 + x, y) for n, ch in enumerate("APTT")
             for y, row in enumerate(ART[ch]) for x, p in enumerate(row) if p == "#"}
    img = {}
    for x, y in solid:
        for k in (2, 1):
            img[(x + k, y + k)] = (90 - 28 * k, 0, 24 - 6 * k)
    for x, y in solid:
        t = y / (H - 1) * 2.999
        col = mix(STOPS[int(t)], STOPS[int(t) + 1], t % 1)
        if (x, y - 1) not in solid or (x - 1, y) not in solid:
            col = mix(col, WHITE, 0.5)
        if (x, y + 1) not in solid and y > 8:            # расплавленный металл
            flicker = random.uniform(-0.35, 0.35) * heat
            col = mix(col, HOT, 0.45 + flicker)
        col = mix(col, (255, 255, 255), 0.6 * max(0, 1 - abs(x + y * 2 - shine - 1.5) / 3.5))
        lx, letter = (x - PAD) % 16, (x - PAD) // 16
        if letter == 0 and lx in (6, 7) and y in (5, 6):          # замок в A
            col = lock
        if letter == 1 and 5 <= lx <= 8 and 4 <= y <= 6:          # перекрестие в P
            col = mix(col, WHITE, aim)
        if glint is not None and letter >= 2 and y >= 4:          # блик по клинкам
            col = mix(col, WHITE, 1 - abs(y - glint) / 2.5)
        img[(x, y)] = col
    return img


def to_cells(img, height):
    grid = []
    for y in range(0, height, 2):
        row = []
        for x in range(W):
            top, low = img.get((x, y)), img.get((x, y + 1))
            if top and low:
                row.append(f"{fg(top)}\033[48;2;{low[0]};{low[1]};{low[2]}m▀{RESET}")
            elif top or low:
                row.append(paint("▀" if top else "▄", top or low))
            else:
                row.append(" ")
        grid.append(row)
    return grid


def logo(shine=REST, heat=0, power=1.0, beam=None, split=0, over=0.0, **parts):
    img = {p: mix(mix((0, 0, 0), c, power), WHITE, over) for p, c in pixels(shine, heat, **parts).items()}
    if beam is not None:                                 # сканирующий луч
        img = {(x, y): mix(c, WHITE, 1 - abs(y - beam) / 3) for (x, y), c in img.items()}
    if split:                                            # глитч: расслоение цвета
        ghost = {(x - split, y): (255, 0, 60) for x, y in img}
        ghost.update({(x + split, y): (0, 220, 235) for x, y in img})
        ghost.update(img)
        img = ghost
    grid = to_cells(img, H + 2)
    if beam is not None and 0 <= beam // 2 < ROWS:
        grid[beam // 2] = [paint("─", (150, 40, 50)) if c == " " else c for c in grid[beam // 2]]
    return grid


def reflection(power=1.0):
    img = pixels()
    mirror = {(x, r): mix((0, 0, 0), img[(x, H - 1 - r * 2)], (0.32 - r * 0.07) * power)
              for x in range(W) for r in range(4) if (x, H - 1 - r * 2) in img}
    return to_cells(mirror, 4)


def text_row(text, color, progress):
    pad, done = (INNER - len(text)) // 2, int((len(text) + 6) * progress) - 6
    row = [" "] * pad
    for i, ch in enumerate(text):
        if ch == " " or progress <= 0 or i >= done + 6:
            row.append(" ")
        elif i < done:
            row.append(paint(ch, color))
        else:
            row.append(paint(random.choice(GLYPHS), (255, 200, 200)))
    return row + [" "] * (INNER - len(row))


def divider(progress):
    half = (INNER / 2 - 4) * progress
    row = []
    for x in range(INNER):
        d = abs(x - (INNER - 1) / 2)
        ch = " " if not progress or d >= max(half, 1) else "◆" if d < 1 else "━" if d < half / 2 else "╌"
        row.append(paint(ch, mix((255, 70, 60), (80, 0, 20), d / (INNER / 2))) if ch != " " else ch)
    return row


def frame(body, lock, build=1.0, comet=None, power=1.0, wave=None, led=True):
    height, mid = len(body) + 2, (INNER + 1) / 2
    w, h = INNER + 1, height - 1

    def position(x, y):
        return x if y == 0 else w + y if x == w else 2 * w + h - x if y == h else 2 * (w + h) - y

    def neon(x, y):
        col = mix((120, 0, 30), (255, 50, 50), abs(x / w - 0.5) * 2)
        if wave is not None:                              # волна света из центра
            col = mix(col, WHITE, 1 - abs(abs(x - mid) - wave) / 7)
        if comet is not None:                             # бегущие огни
            tail = (comet - position(x, y)) % (w + h)
            if tail < 16:
                col = mix(col, WHITE, power * (1 - tail / 16))
        return col

    def part(ch, x, y, color):
        if build < 1:
            left = build * (w + h) - position(x, y) % (w + h)
            if left < 0:
                return " "
            if left < 4:                                  # голова луча
                return paint("✦" if left < 2 else ch, WHITE)
        return paint(ch, color)

    def edge(y, left, right, label):
        plate = f"┤ {label} ├"
        a = (INNER - len(plate)) // 2
        line = "─" * a + plate + "─" * (INNER - len(plate) - a)
        cap = "▄" if y else "▀"
        chars = left + cap * 5 + line[5:-5] + cap * 5 + right
        out = ""
        for x, ch in enumerate(chars):
            if ch == " ":
                out += ch
            elif ch == "●":
                out += part(ch, x, y, (90, 255, 140) if led else (30, 80, 50))
            elif ch.isalnum() or ch == "/":
                out += part(ch, x, y, (255, 225, 215))
            else:
                out += part(ch, x, y, neon(x, y))
        return out

    lines = [edge(0, "▛", "▜", "● APTT // OFFENSIVE CORE")]
    for i, row in enumerate(body):
        y, thick = i + 1, i < 2 or i >= len(body) - 2
        left = "╼" if i == len(body) // 2 else "▌" if thick else "┃"
        right = "╾" if i == len(body) // 2 else "▐" if thick else "┃"
        lines.append(part(left, 0, y, neon(0, y)) + "".join(row) + part(right, w, y, neon(w, y)))
    lines.append(edge(h, "▙", "▟", lock))
    return lines


def compose(grid, version, lock="◉ TARGET LOCKED", mirror=None, text=(1, 1, 1),
            line=1.0, shift=0, **style):
    body = [[" "] * INNER]
    body += [[" "] + r + [" "] for r in grid]
    body += [[" "] + r + [" "] for r in (mirror or [[" "] * W] * 2)]
    body += [divider(line),
             text_row(TITLE, (245, 245, 250), text[0]),
             text_row(f"{STAGES}   ◢ {version} ◣", (255, 80, 70), text[1]),
             text_row(NOTICE, (240, 180, 50), text[2])]
    return [" " * (1 + shift) + l for l in frame(body, lock, **style)]


def banner_lines(version="v1.0.0", theme="crimson"):
    lines = [""] + compose(logo(), version, mirror=reflection()) + [""]
    return [recolor(l, theme) for l in lines]


LOCKED_RED = (255, 20, 40)


def animate(version, stream, theme):
    empty = [[" "] * W for _ in range(ROWS)]
    hidden = dict(text=(0, 0, 0), line=0)
    started, comet, tick = False, 0, time.monotonic()
    red = dict(lock=LOCKED_RED)

    def draw(lines, hold=1.0):
        nonlocal started, tick
        out = f"\033[{len(lines)}F" if started else ""
        out += "".join(recolor(l, theme) + "\033[K\n" for l in lines)
        started = True
        # кадр выводится целиком, без очистки строк - поэтому не мерцает
        stream.write("\033[?2026h" + out + "\033[?2026l")
        stream.flush()
        tick += 0.025 * hold
        time.sleep(max(tick - time.monotonic(), 0))

    def mirrored(**kw):
        return reflection(**kw)

    # 1. рамка из двух лучей
    for i in range(1, 15):
        draw(compose(empty, version, "◌ OFFLINE", build=i / 14, **hidden))
    for wave in (0, 14, 28):
        draw(compose(empty, version, "◌ OFFLINE", wave=wave, **hidden))

    # 2. шифр падает и заполняет силуэт, затем расшифровывается в буквы
    final = logo(**red)
    cipher = [[random.choice(GLYPHS) for _ in range(W)] for _ in range(ROWS)]
    arrive = [random.uniform(0, 12) for _ in range(W)]
    solve = [[30 + y * 3 + random.uniform(0, 18) for _ in range(W)] for y in range(ROWS)]
    for f in range(76):
        grid = []
        for y in range(ROWS):
            row = []
            for x in range(W):
                solid = final[y][x] != " "
                head = (f - arrive[x]) * 0.5              # положение капли
                if random.random() < 0.12:
                    cipher[y][x] = random.choice(GLYPHS)
                left = solve[y][x] - f
                if solid and left <= 0:
                    row.append(final[y][x])
                elif solid and head >= y:
                    if left < 3:
                        row.append(paint("▓" if left < 1.5 else "▒", WHITE if left < 1.5 else (255, 90, 70)))
                    else:
                        row.append(paint(cipher[y][x], WHITE if head - y < 1 else (150, 15, 40)))
                elif x % 2 == 0 and 0 <= head % 14 - y < 3 and f < 55:
                    d = head % 14 - y
                    row.append(paint(cipher[y][x], WHITE if d < 1 else mix((230, 30, 50), (60, 0, 15), d / 3)))
                else:
                    row.append(" ")
            grid.append(row)
        comet += 3
        draw(compose(grid, version, "◜◝◞◟"[f // 3 % 4] + " DECRYPTING", comet=comet, **hidden))

    # 3. удар, искры, расслоение цвета
    for i, shift in enumerate((1, -1, 1, -1, 0, 0, 0, 0)):
        grid = logo(heat=1, split=max(3 - i // 2, 0), **red)
        for _ in range(28 - i * 3):
            x, y = random.randrange(W), random.randrange(ROWS - 3, ROWS)
            if grid[y][x] == " ":
                grid[y][x] = paint(random.choice("·∙*'"), mix(HOT, (200, 20, 30), i / 7))
        draw(compose(grid, version, "◌ IMPACT", shift=shift, **hidden), 1.3)

    # 4. включение с помехами старого монитора
    for i, p in enumerate((0.25, 1, 0.3, 0.3, 1, 0.55, 1, 0.8, 1, 1)):
        grid = logo(power=p, **red)
        for y in random.sample(range(ROWS), max(3 - i // 3, 0)):
            k = random.choice((-3, -2, 2, 3))
            grid[y] = grid[y][-k:] + grid[y][:-k]
        draw(compose(grid, version, "◌ POWER ON", mirror=mirrored(power=p), led=p > 0.5, **hidden), 1.4)

    # 5. блик и подписи
    for i in range(1, 37):
        t = i / 36
        comet += 3
        text = tuple(min(max(t * 2.0 - d, 0), 1) for d in (0.1, 0.45, 0.8))
        grid = logo(shine=-12 + (REST + 12) * (1 - (1 - t) ** 3), heat=1 - t, **red)
        draw(compose(grid, version, "◜◝◞◟"[i // 3 % 4] + " SCANNING", mirror=mirrored(),
                     text=text, line=min(t * 2, 1), comet=comet, power=min((1 - t) * 2.5, 1)))
    for beam in range(-3, H + 5):
        draw(compose(logo(beam=beam, **red), version, "◎ SCANNING", mirror=mirrored()))

    # 6. прицел пробегает по A, P, T, T и фиксируется на P
    stops = [PAD + 6, PAD + 22, PAD + 38, PAD + 54, PAD + 22]
    for a, b in zip(stops, stops[1:]):
        for i in range(1, 8):
            t = i / 7
            x = round(a + (b - a) * t * t * (3 - 2 * t))         # плавный ход
            grid = logo(**red)
            grid[2][x] = paint("⌖", WHITE)
            draw(compose(grid, version, "◎ TARGETING", mirror=mirrored()))
    for aim in (1, 0.2, 1, 0.2, 1, 0.6):
        draw(compose(logo(aim=aim, **red), version, "◎ TARGETING", mirror=mirrored()), 1.6)

    # 7. блик стекает по клинкам и срывается искрой
    for glint in range(3, 17):
        mirror = mirrored()
        if glint >= 13:
            for n in (2, 3):
                for dx in (6, 7):
                    mirror[0][PAD + n * 16 + dx] = paint("✦" if dx == 6 else "·", HOT)
        draw(compose(logo(glint=glint, **red), version, "◎ TARGETING", mirror=mirror), 1.2)

    # 8. перегрузка и ударное кольцо
    for i in range(16):
        over = i / 4 if i < 4 else max(1 - (i - 4) / 8, 0)
        grid = logo(over=min(over, 1), **red)
        radius = (i - 3) * 4.2
        for k in range(90 if radius > 0 else 0):
            angle = k / 90 * 6.2832
            x = round(W / 2 + math.cos(angle) * radius)
            y = round(ROWS / 2 + math.sin(angle) * radius * 0.22)
            if 0 <= x < W and 0 <= y < ROWS and grid[y][x] == " ":
                grid[y][x] = paint("•" if i < 9 else "·", mix(WHITE, (200, 20, 40), i / 12))
        draw(compose(grid, version, "◎ TARGETING", mirror=mirrored()), 1.2)

    # 9. доступ получен: замок в A зеленеет
    for k, wave in enumerate((0, 8, 16, 24, 32, 40)):
        lock = (90, 255, 140) if k % 3 != 1 else WHITE
        draw(compose(logo(lock=lock), version, mirror=mirrored(), wave=wave, led=k % 2 == 1), 1.5)
    draw(compose(logo(), version, mirror=mirrored()))


def print_banner(version="v1.0.0", theme="crimson", stream=sys.stderr, animated=True):
    if os.name == "nt":
        os.system("")
    theme = pick(theme)
    tty = stream.isatty()
    if tty and shutil.get_terminal_size().columns < INNER + 5:
        stream.write(f"APTT {version}\n")
        return
    plain = not tty or "NO_COLOR" in os.environ
    if plain or not animated or "APTT_NO_ANIM" in os.environ:
        out = "\n".join(banner_lines(version, theme)) + "\n"
        stream.write(ANSI.sub("", out) if plain else out)
        return
    stream.write("\033[?25l\n")
    try:
        animate(version, stream, theme)
        stream.write("\n")
    finally:
        stream.write(RESET + "\033[?25h")
        stream.flush()


if __name__ == "__main__":
    print_banner(theme=sys.argv[1] if len(sys.argv) > 1 else "crimson")
