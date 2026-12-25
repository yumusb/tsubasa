# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Draw this repository's stars and forks over time, as stars.svg and stars-dark.svg.

usage: draw.py OUT   (GITHUB_REPOSITORY and GH_TOKEN in the environment)

Each star and fork is drawn at the time it came; one taken back is in neither count.
Under them the releases are the stations of a line. Needs nothing but Python: the
letters are outlines, in print.json.
"""
import datetime as dt
import json
import os
import sys
import urllib.request

LEFT, RIGHT, TOP, BASE, RAIL = 142, 1052, 150, 492, 560
STAR, FORK, SOFT, GRID = "#0087e0", "#f0592a", "#5c6b7e", "#dfe6ee"
DARK = {STAR: "#2390ea", FORK: "#e8622f", SOFT: "#9aa7b6", GRID: "#28323e", "#ffffff": "#0d1117"}
DAY = dt.timedelta(days=1)

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "print.json"), encoding="ascii") as f:
    PRINT = json.load(f)


def fetch(path, accept="application/vnd.github+json"):
    """Every page of a list of the API's."""
    out, page = [], 1
    while True:
        req = urllib.request.Request(f"https://api.github.com/repos/{path}?per_page=100&page={page}", headers={
            "Accept": accept, "Authorization": "Bearer " + os.environ["GH_TOKEN"], "User-Agent": "stars"})
        with urllib.request.urlopen(req, timeout=60) as r:
            got = json.load(r)
        out += got
        if len(got) < 100:
            return out
        page += 1


def width(s, size, weight):
    return sum(PRINT["letters"][weight][c][0] for c in s) * size / 1000


def text(x, y, s, size, weight, fill, anchor="start"):
    x -= width(s, size, weight) * {"start": 0, "middle": .5, "end": 1}[anchor]
    out, at = [], 0
    for c in s:
        adv, d = PRINT["letters"][weight][c]
        if d:
            out.append(f'<path transform="translate({at})" d="{d}"/>')
        at += adv
    return f'<g transform="translate({x:.1f} {y:.1f}) scale({size / 1000:g})" fill="{fill}">{"".join(out)}</g>'


def ticks(day0, now):
    """The time axis: (time, label, whether the label names the whole step) by days, weeks or months."""
    days = (now - day0) / DAY
    if days <= 16:
        return [(day0 + n * DAY, f"{(day0 + n * DAY).day}", True) for n in range(int(days) + 1)]
    if days <= 91:
        return [(t, f"{t.day} {t:%b}", False) for t in (day0 + 7 * n * DAY for n in range(int(days / 7) + 1))]
    step = next(s for s in (1, 2, 3, 6, 12) if days / 30.4 / s <= 13 or s == 12)
    out = []
    for m in range(day0.month, day0.month + int(days / 30.4) + 2):  # months from January of the first year
        t = day0.replace(year=day0.year + m // 12, month=m % 12 + 1, day=1)
        if (t.month - 1) % step == 0 and t <= now:
            out.append((t, str(t.year) if t.month == 1 else f"{t:%b}", False))
    return out


def draw(repo, first, stars, forks, releases, now):
    ink = PRINT["logos"][repo]["ink"]
    day0 = first.replace(hour=0, minute=0, second=0)
    step = next(m * 10 ** e for e in range(1, 9) for m in (1, 2, 2.5, 5) if len(stars) / (m * 10 ** e) <= 6)
    top = step * max(1, -(-len(stars) // step))
    x = lambda t: LEFT + (RIGHT - LEFT) * ((t - day0) / (now - day0))
    y = lambda n: BASE - (BASE - TOP) * n / top
    line = lambda x1, y1, x2, y2, c, w: f'<path d="M{x1:.1f} {y1:.1f}L{x2:.1f} {y2:.1f}" stroke="{c}" stroke-width="{w}"/>'
    o = [f'<g transform="translate(44 26)">{PRINT["logos"][repo]["svg"]}</g>',
         text(1216, 62, "Stars and forks", 35, "700", ink, "end"),
         text(1216, 96, f"to {now.day} {now:%B %Y}, UTC", 22, "500", SOFT, "end")]
    for i in range(round(top / step) + 1):
        if i:
            o.append(line(LEFT, y(i * step), RIGHT, y(i * step), GRID, 1.5))
        o.append(text(LEFT - 16, y(i * step) + 7, f"{round(i * step):,}", 21, "500", SOFT, "end"))

    ends = [y(len(stars)), y(len(forks))]
    ends[0] = min(ends[0], ends[1] - 80)  # room for the names where the two are close
    for times, colour, name, label in ((stars, STAR, "stars", ends[0]), (forks, FORK, "forks", ends[1])):
        d = f"M{x(first):.1f} {BASE}"
        last = x(first)
        for n, t in enumerate(times, 1):
            if x(t) - last >= 1 or n == len(times):  # a step a pixel is as fine as it shows
                d += f"H{x(t):.1f}V{y(n):.1f}"
                last = x(t)
        d += f"H{RIGHT}"
        o.append(f'<path d="{d}V{BASE}Z" fill="{colour}" fill-opacity=".1"/>'
                 f'<path d="{d}" fill="none" stroke="{colour}" stroke-width="4" stroke-linejoin="round" stroke-linecap="round"/>'
                 f'<circle cx="{RIGHT}" cy="{y(len(times)):.1f}" r="8" fill="{colour}"/>')
        o.append(text(RIGHT + 24, label + 17, f"{len(times):,}", 48, "700", ink) + text(RIGHT + 26, label + 45, name, 24, "700", ink))

    o.append(line(LEFT, BASE, RIGHT, BASE, ink, 3))
    marks = ticks(day0, now)
    for (t, label, whole), after in zip(marks, [m[0] for m in marks[1:]] + [marks[-1][0] + DAY]):
        o.append(line(x(t), BASE, x(t), BASE + 8, ink, 2))
        at = x(t + (after - t) / 2) if whole else x(t)
        if at + width(label, 21, "500") / 2 <= RIGHT + 4:
            o.append(text(at, BASE + 30, label, 21, "500", SOFT, "middle"))
    if marks[0][2]:
        o.append(text(LEFT - 16, BASE + 30, f"{day0:%b}", 21, "700", SOFT, "end"))

    # The releases: a candidate by its name, the others by their generation, amid its stations.
    o.append(line(LEFT, RAIL, RIGHT, RAIL, ink, 9) + text(LEFT - 16, RAIL + 7, "releases", 19, "700", ink, "end"))
    names, last = {}, -1e9
    for t, tag in releases:
        name = tag.removeprefix("v").removeprefix("1.0.0-")
        names.setdefault(name if name.startswith("rc") else name.split(".")[0], []).append(x(t))
        if x(t) - last >= 9:
            last = x(t)
            o.append(f'<circle cx="{last:.1f}" cy="{RAIL}" r="8.5" fill="#ffffff" stroke="{ink}" stroke-width="4"/>')
    taken = []
    for name, xs in sorted(names.items(), key=lambda e: (e[0].count("."), -e[1][-1])):
        at, half = sum(xs) / len(xs), width(name, 20, "700") / 2
        if all(at + half + 8 < a or at - half - 8 > b for a, b in taken):
            taken.append((at - half, at + half))
            o.append(text(at, RAIL + 38, name, 20, "700", ink, "middle"))
    head = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 640" width="1280" height="640">'
    title = f"<title>{repo}: {len(stars)} stars, {len(forks)} forks</title>"
    light = head + title + "".join(o) + "</svg>\n"
    dark = light
    for a, b in {**DARK, ink: "#e8eef6"}.items():
        dark = dark.replace(a, b)
    return light.replace(title, title + '<path d="M0 0H1280V640H0Z" fill="#ffffff"/>'), dark


def main():
    path = os.environ["GITHUB_REPOSITORY"]
    when = lambda s: dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    stars = sorted(when(s["starred_at"]) for s in fetch(path + "/stargazers", "application/vnd.github.star+json"))
    forks = sorted(when(f["created_at"]) for f in fetch(path + "/forks"))
    releases = sorted((when(r["published_at"]), r["tag_name"]) for r in fetch(path + "/releases") if not r["draft"])
    if not stars or not releases:
        sys.exit("nothing to draw")
    light, dark = draw(path.split("/")[1], releases[0][0], stars, forks, releases, dt.datetime.now(dt.timezone.utc))
    os.makedirs(sys.argv[1], exist_ok=True)
    for name, svg in (("stars.svg", light), ("stars-dark.svg", dark)):
        with open(os.path.join(sys.argv[1], name), "w", encoding="ascii", newline="\n") as f:
            f.write(svg)
    print(f"{len(stars)} stars, {len(forks)} forks, {len(releases)} releases")


if __name__ == "__main__":
    main()
