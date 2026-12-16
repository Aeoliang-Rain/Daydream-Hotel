// 眠月 · 湖畔。1600 × 1000 设计坐标，分层绘制。
function paint(c, layer, scale, stacked) {
  c.scale(scale, scale);
  c.lineJoin = "round";
  c.lineCap = "round";
  let seed = 239234;
  function r(a = 1, b) {
    seed = (Math.imul(1664525, seed) + 1013904223) >>> 0;
    const t = seed / 4294967296;
    return b === undefined ? t * a : a + (b - a) * t;
  }
  const pick = (a) => a[Math.floor(r(a.length))],
    sin = Math.sin,
    cos = Math.cos,
    pi = Math.PI;
  function grad(x, y, X, Y, ...colors) {
    let gr = c.createLinearGradient(x, y, X, Y);
    colors.forEach((col, i) => gr.addColorStop(i / (colors.length - 1), col));
    return gr;
  }
  const v = (a, b, ...cs) => grad(0, a, 0, b, ...cs);
  function rect(x, y, w, h, col) {
    c.fillStyle = col;
    c.fillRect(x, y, w, h);
  }
  function oval(x, y, w, h, col, rot = 0) {
    c.fillStyle = col;
    c.beginPath();
    c.ellipse(x, y, w, h, rot, 0, 2 * pi);
    c.fill();
  }
  function glow(x, y, w, h, col) {
    c.save();
    c.translate(x, y);
    c.scale(w, h);
    let g = c.createRadialGradient(0, 0, 0, 0, 0, 1);
    g.addColorStop(0, col);
    g.addColorStop(1, col.slice(0, 7) + "00");
    rect(-1, -1, 2, 2, g);
    c.restore();
  }
  function path(d, a, b, w = 1) {
    let p = new Path2D(d);
    if (a) {
      c.fillStyle = a;
      c.fill(p);
    }
    if (b) {
      c.strokeStyle = b;
      c.lineWidth = w;
      c.stroke(p);
    }
  }
  function line(x, y, X, Y, col, w = 1) {
    c.strokeStyle = col;
    c.lineWidth = w;
    c.beginPath();
    c.moveTo(x, y);
    c.lineTo(X, Y);
    c.stroke();
  }
  function poly(pts, a, b, w) {
    path("M" + pts.join(" ") + "Z", a, b, w);
  }
  function along(x, y, s, fn) {
    c.save();
    c.translate(x, y);
    c.scale(s, s);
    fn();
    c.restore();
  }
  function star(x, y, s, col) {
    glow(x, y, s * 1.5, s * 1.5, "#ffdeb342");
    along(x, y, s, () =>
      path("M0 -1.3 Q.06 -.08 .83 0 Q.06 .06 0 1.3 Q-.06 .06 -.83 0 Q-.06 -.08 0 -1.3", col),
    );
  }
  function pine(x, y, h, col, lit) {
    let w = h * r(0.113, 0.235);
    poly([x - h * 0.018, y, x, y - h * 1.035, x + h * 0.018, y], col);
    for (let i = 0; i < 26; i++) {
      let j = i / 27,
        Y = y - h + h * j * 0.95;
      for (let side of [-1, 1]) {
        let e = side * w * (0.043 + j * 1.03) * r(0.52, 1.08),
          f = r(0.066, 0.165) * h;
        let a = [0, 0];
        for (let k = 1; k <= 7; k++) {
          let t = k / 7;
          a.push(t * e + r(-0.012, 0.012) * h, t * f + r(-0.017, 0.02) * h);
        }
        for (let k = 7; k >= 0; k--) {
          let t = k / 7;
          a.push(t * e * r(0.68, 1), t * f + r(0.015, 0.072) * h);
        }
        let col2 = lit && side > 0 && r() < 0.33 ? lit : col;
        c.save();
        c.translate(x, Y);
        poly(a, col2);
        c.restore();
      }
    }
  }
  if (layer === 0) {
    rect(0, 0, 1600, 1000, v(0, 690, "#0d1640", "#263778", "#5455a0", "#be82ba", "#ffc4ab"));
    glow(650, 575, 895, 396, "#ffab8f96");
    glow(392, 222, 700, 400, "#457cda67");
    for (let i = 0; i < 680; i++) {
      let x = r(1600),
        y = 455 - 0.38 * x + (r() + r() + r() - 1.5) * 144;
      glow(x, y, r(14, 136), r(10, 60), pick(["#b9a3ff0c", "#77c8ff0b", "#ffd4f40a", "#16244e0c"]));
    }
    for (let i = 0; i < 1750; i++) {
      let x = r(1600),
        y = i < 900 ? r(520) : 455 - 0.38 * x + (r() + r() + r() - 1.5) * 108;
      let s = r() ** 6 * 1.35 + 0.22;
      c.globalAlpha = r(0.28, 1);
      oval(x, y, s, s, pick(["#ffdece", "#c3deff", "#fff4dc", "#eeeaff"]));
      if (s > 1.25) glow(x, y, s * 5, s * 5, "#b5cfff65");
    }
    c.globalAlpha = 1;
    for (let [x, y, s] of [
      [110, 164, 4],
      [412, 96, 4],
      [689, 191, 7],
      [201, 352, 6],
      [822, 84, 4],
      [84, 257, 3],
      [605, 73, 3],
      [385, 306, 4],
      [1504, 158, 5],
      [937, 210, 3],
      [1278, 98, 6],
      [356, 250, 3],
    ])
      star(x, y, s, "#fff8dc");
    const trails = stacked
      ? [
          [546, 217, 236],
          [590, 231, 104],
          [739, 117, 109],
          [866, 144, 80],
        ]
      : [
          [574, 204, 180],
          [701, 245, 98],
          [130, 103, 65],
          [959, 160, 130],
        ];
    for (const [x, y, s] of trails) {
      line(x, y, x + s, y - s * 0.54, grad(x, y, x + s, y - s * 0.54, "#fff8d9", "#ffe4cb00"), 1.4);
      glow(x, y, 16, 12, "#ffedbf77");
      oval(x, y, 1.6, 1.4, "#fff9e7");
    }
    const X = stacked ? 1021 : 251,
      Y = stacked ? 220 : 216,
      R = 110;
    glow(X, Y, 326, 326, "#f7abd84d");
    glow(X, Y, 186, 186, "#ffd89d60");
    glow(X - 29, Y + 23, 125, 123, "#ffcf96ab");
    along(X, Y, stacked ? 0.906 : 1, () => {
      c.save();
      c.rotate(-0.35);
      let d = "M 76 -79 A110 110 0 1 0 93 59 C 6 90 -31 -39 76 -79Z";
      path(d, v(-113, 114, "#fffee5", "#fff5bf", "#ffc382"), "#fffbee", 1.2);
      c.clip(new Path2D(d));
      for (let i = 0; i < 450; i++) {
        let s = r() ** 5 * 10 + 0.2;
        oval(r(-103, 110), r(-110, 110), s, s, pick(["#f69c6716", "#fffdf320", "#ffe49d1e"]));
      }
      c.restore();
      c.save();
      c.rotate(-0.56);
      c.strokeStyle = "#fcdbab73";
      c.lineWidth = 0.68;
      c.beginPath();
      c.ellipse(0, 2, 170, 122, 0, 3.43, 5.4);
      c.stroke();
      c.restore();
    });
    if (stacked) {
      star(1074, 212, 11, "#ffedaa");
      star(1120, 178, 5, "#fff6d3");
      star(890, 237, 5, "#ffe8b0");
    } else {
      star(310, 205, 11, "#ffedaa");
      star(356, 167, 5, "#fff6d3");
      star(97, 248, 5, "#ffe8b0");
    }
    function cloud(x, y, w, h, light, top, base) {
      c.save();
      c.translate(x, y);
      c.scale(w / 480, h / 165);
      let d =
        "M-12 165 C19 154 42 154 50 150 Q56 126 91 132 Q102 100 132 109 Q141 84 158 91 C140 50 177 30 211 44 C211 16 256 -6 281 22 C335 3 368 50 352 90 C393 72 414 107 407 129 Q441 121 455 148 L520 163 L460 166 Z";
      path(d, v(20, 167, light, top, base));
      c.clip(new Path2D(d));
      for (let i = 0; i < 180; i++) {
        let dx = r(470),
          dy = r(28, 170),
          a = r(1, 10);
        oval(dx, dy, a * r(1, 3), a, pick([top + "22", base + "11", light + "16"]));
      }
      path(
        "M80 153Q95 126 130 131Q163 106 209 125Q208 95 254 97Q273 46 325 73Q350 95 332 116Q379 106 376 142L475 168H0Z",
        v(60, 167, top + "aa", base + "b0"),
      );
      c.restore();
    }
    if (stacked) {
      cloud(171, 268, 505, 243, "#fec2c8", "#a98ac6", "#7373ba");
      cloud(913, 320, 455, 192, "#ffd1be", "#e692bb", "#c782ae");
      cloud(1312, 193, 495, 300, "#ffd4c1", "#d78cbc", "#7475bc");
      cloud(433, 409, 330, 114, "#ffe0c7", "#fcaec1", "#ce8fbb");
    } else {
      cloud(-183, 257, 465, 245, "#fec2c8", "#a98ac6", "#7373ba");
      cloud(655, 313, 455, 192, "#ffd1be", "#e692bb", "#c782ae");
      cloud(1312, 193, 495, 300, "#ffd4c1", "#d78cbc", "#7475bc");
      cloud(166, 406, 330, 114, "#ffe0c7", "#fcaec1", "#ce8fbb");
    }
    for (let i = 0; i < 200; i++) {
      let x = r(-80, 1650),
        y = r(292, 551),
        w = r(18, 200),
        h = r(1, 6);
      c.globalAlpha = r(0.06, 0.45);
      poly(
        [
          x,
          y,
          x + w * 0.16,
          y - h,
          x + w * 0.38,
          y - h * 0.5,
          x + w * 0.47,
          y - h * 1.45,
          x + w * 0.68,
          y - h,
          x + w,
          y - 3,
          x + w * 0.7,
          y + h * 0.1,
        ],
        pick(["#ffc9b7", "#ffe5c7", "#ffafba"]),
      );
    }
    c.globalAlpha = 1;
    for (let i = 0; i < 4; i++) {
      let a = [],
        y0 = 495 + i * 53;
      for (let x = -40; x < 1680; x += 4) {
        let y =
          y0 +
          (sin(x / 68 + i * 2.3) * 23 +
            sin(x / 172 - i * 2) * 36 +
            sin(x / 23) * 5 +
            sin(x / 7) * 2 +
            r(-3, 3)) *
            (1 - i * 0.12);
        a.push(x, y);
      }
      poly(
        [...a, 1640, 775, -40, 775],
        v(
          y0 - 55,
          715,
          ["#9b72ab", "#7464a3", "#514886", "#34346a"][i],
          ["#ffb09f", "#da8da8", "#9674a5", "#716098"][i],
        ),
      );
    }
    glow(726, 638, 364, 105, "#ffb77f96");
    for (let i = 0; i < 850; i++) {
      let x = r(1600),
        y = r(656, 700) - Math.max(0, 27 * Math.cos(x / 149)),
        h = r(3, 12),
        w = r(6, 18);
      rect(x, y, w, 710 - y, "#49406b");
      poly([x - 1, y, x + w * 0.45, y - h * 0.7, x + w + 2, y], "#48375c");
      for (let k = 0; k < 3; k++)
        if (r() < 0.67)
          rect(
            x + k * 2.8 + 1,
            y + 1,
            r(0.8, 2.1),
            r(1, 2.2),
            pick(["#ffc87a", "#fff7b3", "#ff9984"]),
          );
    }
    for (let i = 0; i < 13; i++) {
      let x = r(718, 1021);
      pine(x, 677, r(18, 42), "#504475");
    }
    along(888, 649, 0.82, () => {
      rect(-7, -28, 14, 35, "#584569");
      poly([-10, -27, 0, -64, 10, -27], "#504066");
      for (let j = -4; j < 5; j += 4) rect(j, -22, 2, 6, "#ffe49e");
    });
    for (let i = 0; i < 32; i++) {
      let x = i * 60 - 9;
      rect(x, 646, 60, 6, "#494275");
      rect(x, 645, 60, 1, "#f9b2a1");
      path("M" + x + " 650 h60 v59 h-7 v-28 a23 23 0 0 0 -46 0 v28 h-7Z", "#494274");
      line(x, 647, x, 638, "#4c4467", 1.6);
      glow(x, 637, 11, 10, "#ffc48b7c");
      oval(x, 637, 2, 2, "#ffecab");
    }
    rect(0, 704, 1600, 296, v(704, 1000, "#b592c1", "#7369ab", "#343d81", "#182655"));
    glow(739, 706, 340, 102, "#ffb699b0");
    for (let i = 0; i < 1850; i++) {
      let x = r(1600),
        y = 704 + r() ** 1.8 * 296;
      rect(
        x,
        y,
        r(2, 46),
        r(0.4, 1.65),
        pick(["#ffe0cc34", "#2d297938", "#ffbfb125", "#ffd59026"]),
      );
    }
    for (let i = 0; i < 36; i++) {
      let x = i * 60 - 9;
      for (let j = 0; j < 12; j++)
        rect(x + r(-7, 7), 704 + r() ** 2 * 52, r(3, 15), r(0.45, 1.7), "#ffde9380");
    }
  }

  if (layer === 1) {
    if (stacked) {
      for (let i = 0; i < 146; i++) {
        let right = r() > 0.5,
          x = right ? r(1029, 1650) : r(-5, 548),
          dist = Math.abs(x - 800);
        pine(
          x,
          724,
          r(64, 151) + Math.max(0, dist - 220) * 0.57,
          pick(["#343667", "#48437e", "#3b396c"]),
          "#6765a3",
        );
      }
      c.save();
      c.translate(351, 0);
    }
    for (let i = 0; i < 132; i++) {
      let x = r(-25, 675),
        y = 712 + 22 * sin(x / 163);
      pine(
        x,
        y,
        r(30, 124) + Math.max(0, 149 - x * 0.53),
        pick(["#343667", "#48437e", "#3b396c"]),
        "#6765a3",
      );
    }
    path(
      "M-80 625Q106 660 250 649T563 687Q642 702 667 732Q711 749 595 762Q353 748 266 774Q185 815 -29 799Z",
      v(632, 795, "#504878", "#2b2a51", "#141c44"),
    );
    function win(x, y, w, h, off = false) {
      let a = w / 2,
        d = "M0 " + h + "V" + a + "a" + a + " " + a + " 0 0 1 " + w + " 0V" + h + "Z";
      along(x, y, 1, () => {
        path(d, "#463456", "#ffcd93", 3.7);
        path(
          d,
          off ? "#5d5183" : v(0, h, "#ff9856", "#ffe084", "#fff3be", "#fc9766"),
          "#392647",
          2,
        );
        if (!off) {
          glow(a, h * 0.6, w * 1.55, h * 1.2, "#ffb8446b");
          poly([1, a, w * 0.32, 1, w * 0.21, h, 1, h], "#ee734d88");
        }
        line(a, 1, a, h, "#672f45", 1.25);
        line(0, a + 1, w, a + 1, "#672e48", 1.2);
        if (h > 33) line(0, h * 0.68, w, h * 0.68, "#823b45", 1);
        rect(-3, h, w + 6, 2, "#ffbd83");
        rect(-2, h + 2, w + 6, 3, "#502e52");
      });
    }
    function roof(x, y, w, h, cap = 0) {
      let d =
        "M" +
        (x - w / 2) +
        " " +
        y +
        "L" +
        (x - cap / 2) +
        " " +
        (y - h) +
        "h" +
        cap +
        "L" +
        (x + w / 2) +
        " " +
        y +
        "Z";
      path(d, grad(x - w / 2, y, x + w / 2, y, "#141e4b", "#4d4a8c", "#191d4c"), "#232047", 3);
      c.save();
      c.clip(new Path2D(d));
      poly([x - w / 2, y, x - cap / 2, y - h, x + cap / 2, y - h, x + w * 0.22, y], "#6865ad63");
      for (let Y = y - 4; Y > y - h; Y -= 5) {
        line(x - w / 2, Y, x + w / 2, Y, "#151838bb", 1.1);
        line(x - w / 2, Y + 1, x + w / 2, Y + 1, "#bbb1e85c", 0.8);
        for (let X = x - w / 2 + r(7); X < x + w / 2; X += 7)
          line(X, Y, X + 1, Y + 4, "#211e4c7d", 0.6);
      }
      for (let i = -2; i <= 2; i++)
        line(x + (cap * i) / 6, y - h, x + (w * i) / 5, y, "#111a42aa", 1.9);
      c.restore();
      line(x - w / 2, y, x - cap / 2, y - h, "#fec8a6", 2.4);
      line(x + cap / 2, y - h, x + w / 2, y, "#ad83b4", 1.8);
      line(x - w * 0.5, y, x + w * 0.5, y, "#1c183c", 8);
      line(x - w * 0.5, y - 4, x + w * 0.5, y - 4, "#ed9d80", 1.7);
    }
    function pole(x, y, h, flag = false) {
      line(x, y, x, y - h, "#311f4c", 2);
      line(x - 1, y, x - 1, y - h, "#ffc879", 0.9);
      oval(x, y - h, 3.2, 3.2, "#ffdd84");
      glow(x, y - h, 10, 10, "#ffbd655d");
      if (flag)
        along(x, y - h + 3, 1, () =>
          path(
            "M0 1Q11 -2 22 4T52 8Q41 11 34 16Q26 21 19 15Q8 10 0 14Z",
            v(0, 20, "#ffcf75", "#ef6a5a"),
            "#ffdb8b",
            0.8,
          ),
        );
    }
    function tower(x, y, w, h, t) {
      rect(
        x - w / 2,
        y,
        w,
        h,
        grad(x - w / 2, y, x + w / 2, y, "#f9a075", "#a66671", "#55375c", "#262251"),
      );
      rect(x - w / 2 + 3, y, w * 0.16, h, "#fcc58e44");
      for (let j = y + 8; j < y + h - 22; j += 50) {
        for (let a of [-0.32, -0.01, 0.29]) win(x + a * w - w * 0.075, j, w * 0.15, 28, r() < 0.2);
        rect(x - w / 2 - 3, j + 35, w + 6, 6, "#442245");
        rect(x - w / 2 - 3, j + 36, w + 6, 1.5, "#f29a79");
      }
      roof(x, y, w * 1.4, t);
      pole(x, y - t, 24);
      line(x - w * 0.46, y - t * 0.29, x + w * 0.46, y - t * 0.29, "#f19d7d", 2);
    }
    tower(378, 434, 68, 207, 142);
    tower(570, 494, 61, 179, 119);
    rect(239, 492, 352, 188, grad(239, 470, 581, 613, "#ffba7c", "#bd7381", "#70416a", "#3d315c"));
    rect(297, 384, 30, 84, "#4e3450");
    rect(293, 379, 38, 7, "#292048");
    rect(293, 379, 35, 2, "#d1907f");
    for (let i = 0; i < 20; i++)
      glow(311 + Math.sin(i / 5) * 8 + i ** 1.4, 375 - i * 4, 9 + i * 1.5, 8 + i, "#ffced715");
    roof(415, 501, 405, 95, 236);
    for (let x of [306, 361, 529]) {
      rect(x - 15, 454, 30, 31, "#df8c77");
      roof(x, 451, 43, 29);
      win(x - 7, 456, 14, 22);
    }
    for (let j = 0; j < 3; j++) {
      let y = 508 + j * 58;
      for (let i = 0; i < 11; i++) {
        let x = 250 + 30 * i;
        win(x, y + 4, 16, 33, r() < 0.22);
        rect(x - 8, y, 3, 58, "#412545");
        rect(x - 6, y, 1.6, 57, "#faac76");
      }
      rect(236, y + 43, 356, 8, "#372044");
      rect(236, y + 45, 356, 1.5, "#ef9b7e");
    }
    tower(243, 536, 69, 139, 116);
    tower(601, 546, 59, 136, 89);
    tower(343, 546, 52, 119, 92);
    along(449, 0, 1, () => {
      let f = "M-80 670V478L0 352L80 478V670Z";
      path(f, grad(-80, 497, 79, 492, "#ad5760", "#f8b17a", "#d68075", "#864c68"), "#492643", 3);
      for (let j = 496; j < 664; j += 7) line(-77, j, 75, j, "#43376035", 0.9);
      for (let x of [-74, -64, 61, 71]) {
        rect(x, 477, 5, 187, "#472046");
        rect(x, 477, 1.5, 187, "#ffaf7f");
      }
      path("M-101 503L-7 351L0 334L12 358L100 500L83 501L0 375L-84 503Z", "#171b48", "#2f254e", 3);
      for (let i of [-1, 1]) {
        line(0, 349, 99 * i, 501, i === -1 ? "#ffc296" : "#d58988", 3);
        line(0, 367, 84 * i, 500, "#f8b176", 1.9);
        line(0, 378, 76 * i, 496, "#613052", 3);
        for (let j = 0; j < 6; j++) {
          let x = i * (14 + 10 * j);
          line(x, 389 + j * 15, x, 405 + j * 15, "#633350", 3);
        }
      }
      pole(0, 348, 49, true);
      oval(0, 451, 31, 31, "#572646");
      oval(0, 451, 28, 28, "#ffbd68");
      oval(0, 451, 26, 26, "#492046");
      oval(0, 451, 23, 23, v(428, 474, "#fff7c5", "#ffb859"));
      glow(0, 451, 62, 62, "#ffb54152");
      for (let i = 0; i < 12; i++)
        line(
          18 * sin((i * pi) / 6),
          451 + 18 * cos((i * pi) / 6),
          21 * sin((i * pi) / 6),
          451 + 21 * cos((i * pi) / 6),
          "#633054",
          2,
        );
      line(0, 451, 0, 433, "#4b2143", 2.6);
      line(0, 451, 10, 455, "#4b2143", 3);
      oval(0, 451, 2.6, 2.6, "#462248");
      rect(-76, 488, 152, 9, "#502648");
      rect(-76, 489, 152, 2, "#ffcc93");
      for (let x of [-44, -15, 15, 44]) win(x - 10, 501, 20, 39);
      for (let i = -67; i < 67; i += 6) line(i, 530, i, 552, "#482749", 2.2);
      rect(-79, 528, 158, 3, "#40203d");
      rect(-80, 529, 160, 1, "#ffbc82");
      rect(-82, 548, 164, 9, "#312045");
      rect(-82, 549, 164, 2, "#ffba7d");
      for (let x of [-55, 55]) win(x - 9, 582, 18, 54);
      path("M-37 663V608A37 37 0 0 1 37 608V663Z", "#643044", "#fbb972", 4);
      win(-28, 582, 56, 77);
      line(0, 601, 0, 660, "#582040", 4);
      for (let x of [-13, 13]) line(x, 610, x, 658, "#693441", 2);
      for (let x of [-43, 42]) {
        rect(x - 4, 601, 8, 65, "#332144");
        rect(x - 3, 601, 2, 62, "#fc965c");
      }
      roof(0, 604, 116, 34, 70);
      glow(0, 646, 89, 91, "#ffaf3f75");
      for (let j = 0; j < 8; j++) {
        let w = 79 + 7 * j;
        rect(-w / 2, 658 + j * 5, w, 6, "#813f51");
        rect(-w / 2, 658 + j * 5, w, 2.6, "#ffc477");
      }
    });
    for (let i = 0; i < 39; i++) {
      let x = r(115, 682);
      if (x > 355 && x < 540) continue;
      let h = r(40, 117) + (x < 215 ? 145 : 0);
      pine(x, 704 + r(-22, 14), h, pick(["#26204d", "#252553", "#373461"]), "#555184");
    }

    function lamp(x, y, s) {
      along(x, y, s, () => {
        rect(-2, -42, 4, 42, "#151739");
        rect(-5, -6, 10, 7, "#191535");
        path("M-6 -57H6L4 -41H-4Z", "#ffefaf", "#221538", 2);
        poly([-10, -57, 0, -66, 10, -57], "#271844");
        glow(0, -48, 36, 36, "#ff9d427a");
        glow(0, -48, 14, 14, "#ffce74ae");
        rect(-2, -54, 4, 10, "#fffee3");
      });
    }
    for (let i = 0; i < 1100; i++) {
      let x = r(0, 687),
        y = r(670, 714) + 13 * sin(x / 30);
      if (x > 375 && x < 517) continue;
      oval(
        x,
        y,
        r(1, 5),
        r(1, 3),
        pick([
          "#913e63",
          "#fda572",
          "#673563",
          "#50325e",
          "#242442",
          "#ef7982",
          "#292248",
          "#21214a",
        ]),
        r(3),
      );
    }
    path(
      "M340 751Q432 722 395 695H506Q473 716 541 730L460 741Z",
      v(695, 755, "#fcaf68", "#6d4066", "#27234a"),
    );
    for (let i = 0; i < 76; i++) {
      let x = i * 9;
      let y = 732 + 19 * sin(x / 130);
      if (x > 386 && x < 533) continue;
      line(x, y, x, y - 24, "#231c3e", 3);
      line(x, y - 21, x + 9, y - 21 + 1.32 * cos(x / 130), "#da8261", 1.2);
    }
    for (let x of [115, 188, 300, 385, 533, 644]) lamp(x, 731 + 18 * sin(x / 130), 0.79);
    for (let i = 0; i < 1300; i++) {
      let x = r(705),
        y = r(758, 966) + 22 * sin(x / 125);
      rect(x, y, r(3, 33), r(0.6, 2.5), pick(["#17204e9b", "#2d2c62b0", "#1419407d", "#88497753"]));
    }
    for (let x of [
      80, 121, 185, 259, 301, 340, 379, 399, 427, 444, 455, 469, 502, 522, 553, 587, 605, 645,
    ]) {
      let h = r(72, 178),
        y = 765 + 18 * sin(x / 130);
      glow(x, y + 27, 36, h * 0.69, "#ff9c573c");
      for (let j = 0; j < 54; j++) {
        let f = r() ** 1.6,
          b = 4 + f * 22;
        rect(
          x + r(-b, b) - 5,
          y + f * h,
          r(3, 17),
          r(0.6, 2),
          pick(["#ff9755b3", "#ffc870c9", "#ffe9a484", "#fca17587"]),
        );
      }
    }
    for (let j = 0; j < 590; j++) {
      let x = r(10, 782),
        y = r(759, 1000);
      rect(x, y, r(1, 42), r(0.7, 2.3), pick(["#28316a8f", "#a394d34d", "#22256485", "#ffdcb34f"]));
    }
    for (let i = 0; i < 12; i++) {
      let x = 559 + i * 21,
        y = 738 + i * 3;
      rect(x, y, 5, 38, "#231a3f");
      rect(x - 3, y - 2, 11, 5, "#483655");
      line(x - 3, y - 2, x + 7, y - 2, "#ffa880");
    }
    poly([546, 733, 798, 758, 789, 768, 551, 743], "#29183b");
    line(550, 733, 798, 758, "#fbad74", 1.45);
    lamp(777, 757, 0.68);
    for (let x of [75, 110, 40, 2, 162]) pine(x, 795, r(310, 502), "#131940", "#2e2d5e");
    if (stacked) {
      c.restore();
      for (let side of [-1, 1]) {
        for (let j = 0; j < 44; j++) {
          let offset = r(338, 815);
          let x = 800 + side * offset;
          pine(
            x,
            r(771, 871),
            r(70, 161) + Math.max(0, offset - 323) * 0.97,
            pick(["#191945", "#121639", "#171e46"]),
            "#333366",
          );
        }
      }
    } else {
      for (let i = 0; i < 24; i++) {
        let x = r(1280, 1700);
        pine(x, 830 + r(50), r(164, 429), "#141e45", "#333769");
      }
    }
  }
  if (layer === 2 && stacked) {
    for (let side of [-1, 1]) {
      c.save();
      c.translate(800, 0);
      c.scale(side, 1);
      path(
        "M243 878 Q402 775 512 731 Q570 674 832 676 V1000 H110Q301 938 234 932L267 908L209 912Z",
        "#171a43",
      );
      for (let j = 0; j < 72; j++) {
        let x = r(285, 781),
          y = 852 - (x - 285) * 0.42 + r(110);
        for (let k = 0; k < 18; k++) {
          let t = r(-37, 38);
          oval(
            x + t,
            y - r(12, 46),
            r(3, 9),
            r(7, 25),
            pick(["#121a44", "#302961", "#24346a", "#41447c", "#181841"]),
            r(-1.3, 1.5),
          );
        }
        if (r() < 0.46) {
          for (let k = 0; k < 8; k++) {
            let u = x + r(-16, 11),
              b = y - r(32, 62);
            let col = pick(["#efa1b7", "#758ade", "#7873d9", "#b586db", "#6e5ac5"]);
            for (let j = 0; j < 5; j++) {
              let t = j * 1.257;
              oval(u + 4 * cos(t), b + 4 * sin(t), 4, 2.4, col, t);
            }
            oval(u, b, 1.2, 1.2, "#ffe291");
          }
        }
      }
      c.restore();
    }
    rect(0, 0, 1600, 1000, v(0, 1000, "#10113349", "#22236500", "#4e193900", "#1015321c"));
  } else if (layer === 2) {
    path(
      "M-12 738Q212 821 300 1026H-12ZM554 1031Q769 849 955 886Q1473 960 1632 756V1039Z",
      "#111535",
    );
    function spray(x, y, s, lit) {
      along(x, y, s, () => {
        let a = r(-52, 55),
          h = r(24, 95);
        line(0, 0, a, -h, "#181839", 2.6);
        for (let j = 0; j < 6; j++) {
          let b = r(0.15, 1);
          oval(
            a * b,
            -h * b,
            r(3, 9),
            r(10, 26),
            pick(["#121a44", "#302961", "#24346a", "#41447c", "#181841"]),
            r(-1.3, 1.5),
          );
        }
        if (lit)
          for (let i = 0; i < 8; i++) {
            let b = a + r(-15, 15),
              f = -h + r(-10, 8);
            let col = pick([
              "#7873d9",
              "#b586db",
              "#484caa",
              "#ef94c9",
              "#726bdf",
              "#6e5ac5",
              "#fa88a9",
            ]);
            for (let j = 0; j < 5; j++) {
              let t = j * 1.257;
              oval(b + 3 * cos(t), f + 3 * sin(t), 3.8, 2.2, col, t);
            }
            oval(b, f, 1.4, 1.4, "#ffde98");
          }
      });
    }
    for (let i = 0; i < 262; i++) {
      let x = r(-10, 1640),
        y =
          1068 -
          255 * Math.exp(-Math.abs(x) / 195) -
          181 * Math.exp(-Math.abs(x - 885) / 268) -
          175 * Math.exp(-Math.abs(x - 1570) / 155) +
          r(82);
      spray(x, y, r(0.4, 1.45), r() < 0.33);
    }
    for (let i = 0; i < 140; i++) {
      let x = r(1630),
        y = r(820, 1010);
      glow(x, y, 4, 5, "#ffc56670");
      oval(x, y, 0.9, 1, "#ffedba");
    }
    let light = v(0, 1000, "#14133924", "#4e2a6100", "#7d265600", "#0a0e362e");
    rect(0, 0, 1600, 1000, light);
    for (let i = 0; i < 4; i++) {
      let x = r(466, 564),
        y = r(884, 964);
      oval(x, y, 60, 2, "#9b86da44");
    }
    for (let i = 0; i < 120; i++) {
      let x = r(-18, 218),
        y = r(0, 1) * (95 - x * 0.36) - 13;
      oval(
        x,
        y,
        r(5, 12),
        r(3, 7),
        pick(["#101538", "#121741", "#16183d", "#262658"]),
        r(-1.3, 0.9),
      );
    }
    path("M-20 110Q28 51 97 52T219 -20H-10Z", "#10153a");
    for (let x of [44, 116, 166]) {
      let y = 157 - x * 0.58;
      line(x, 0, x, y, "#756083", 0.8);
      oval(x, y - 14, 2.5, 2.5, "#e8b16c");
      poly([x, y - 8, x + 5, y, x, y + 9, x - 5, y], "#ffdf88");
      glow(x, y, 16, 18, "#ffbb6482");
    }
  }
}

export function mount(root) {
  if (
    typeof Path2D !== "function" ||
    typeof matchMedia !== "function" ||
    typeof ResizeObserver !== "function" ||
    !document.createElement("canvas").getContext("2d")
  )
    return () => {};

  const life = new AbortController();
  const holder = document.createElement("template");
  holder.innerHTML =
    '<div id="land" class="moon-view" aria-hidden="true"><canvas id="pool"></canvas><div class="motes"></div><div id="frame"><canvas id="sky"></canvas><canvas class="inn"></canvas><canvas class="near"></canvas><div class="skyfx"></div></div></div>';
  const view = holder.content.firstElementChild;
  root.prepend(view);
  const $ = (s) => root.querySelector(s),
    box = $(".moon-panel, .page-column"),
    land = $("#land"),
    frame = $("#frame");

  const pool = $("#pool"),
    motes = $(".motes");
  const layers = [...frame.querySelectorAll("canvas")];
  const reduce = matchMedia("(prefers-reduced-motion:reduce)");
  let lastMode,
    stacked = false;
  // CSS owns composition. Only redraw the three static layers on a layout change.
  function fit() {
    const w = land.clientWidth,
      h = land.clientHeight;
    if (!w || !h) return;
    const style = getComputedStyle(root);
    const mode = style.getPropertyValue("--composition").trim();
    stacked = mode !== "wide";
    if ((mode === "wide") !== (lastMode === "wide") || lastMode === undefined) {
      const factor = stacked ? 1 : 1.5;
      for (const [i, canvas] of layers.entries()) {
        canvas.width = 1600 * factor;
        canvas.height = 1000 * factor;
        paint(canvas.getContext("2d"), i, factor, stacked);
      }
      if (!stacked) {
        pool.width = pool.height = 0;
        motes.replaceChildren();
      }
    }
    lastMode = mode;
    if (stacked) {
      const side = mode === "side";
      const top = side ? h : parseFloat(style.paddingTop);
      const cx = side ? w * 0.221 : w * 0.5;
      const scale = Math.max((w + 3) / (side ? 2020 : 1590), top / 920);
      frame.style.transform = `translate3d(${Math.round(cx - 800 * scale)}px,${Math.round(top - 922 * scale)}px,0) scale(${scale})`;
      water(w, h, top, cx);
      return;
    }
    const scale = Math.max((w + 12) / 1580, (h + 12) / 982);
    const center = box.offsetLeft * 0.49;
    const x = Math.min(-6, Math.max(w - 1600 * scale + 6, center - 430 * scale));
    const y = Math.min(-6, Math.max(h + 6 - 1000 * scale, (h - 1000 * scale) * 0.36));
    frame.style.transform =
      "translate3d(" + Math.round(x) + "px," + Math.round(y) + "px,0) scale(" + scale + ")";
  }
  function water(w, h, top, cx) {
    const ratio = Math.min(2, devicePixelRatio || 1);
    pool.width = w * ratio;
    pool.height = h * ratio;
    const c = pool.getContext("2d");
    c.scale(ratio, ratio);
    let seed = 7109;
    const r = () => (seed = (Math.imul(1664525, seed) + 1013904223) >>> 0) / 4294967296;
    const gl = (x, y, rx, ry, col) => {
      c.save();
      c.translate(x, y);
      c.scale(rx, ry);
      let g = c.createRadialGradient(0, 0, 0, 0, 0, 1);
      g.addColorStop(0, col);
      g.addColorStop(1, "#00000000");
      c.fillStyle = g;
      c.fillRect(-1, -1, 2, 2);
      c.restore();
    };
    const base = c.createLinearGradient(0, top * 0.68, 0, h);
    ["#393665", "#2c2e67", "#1f2856", "#172049", "#101933"].forEach((col, i) =>
      base.addColorStop(i * 0.25, col),
    );
    c.fillStyle = base;
    c.fillRect(0, 0, w, h);
    gl(cx, top - 31, w * 0.7, 121, "#fd969047");
    gl(w, top + 102, w * 0.86, 313, "#b570be33");
    gl(0, h - 55, w * 0.83, 234, "#5b6cdd47");
    gl(cx, h - 25, w * 0.77, 149, "#5651ae34");
    for (let j = 0; j < 1420; j++) {
      const x = r() * w,
        y = top * 0.72 + r() * (h - top * 0.72),
        dist = Math.abs(cx - x) / w;
      c.globalAlpha = (0.2 + r() * 0.8) * (0.35 + dist) * Math.max(0.14, 1 - (y - top) / 140);
      c.fillStyle = ["#ffc2ad73", "#7b82d24b", "#677bb071", "#bca6e344"][j % 4];
      c.fillRect(x, y, 3 + r() * 22, 0.35 + r() * 0.76);
    }
    c.globalAlpha = 1;
    for (let side of [-1, 1]) {
      c.save();
      c.translate(side < 0 ? 0 : w, h);
      c.scale(-side, 1);
      for (let i = 0; i < 96; i++) {
        let x = r() * w * 0.4,
          y = -Math.pow(1 - x / (w * 0.4), 2) * (50 + r() * 47) + r() * 34;
        c.strokeStyle = "#101733";
        c.lineWidth = 1.3;
        c.beginPath();
        c.moveTo(x + 12, 0);
        c.quadraticCurveTo(x + 9, y * 0.4, x, y);
        c.stroke();
        for (let j = 0; j < 8; j++) {
          let t = r();
          c.fillStyle = ["#12183a", "#242761", "#293362", "#161d49", "#1d284f"][j % 5];
          c.beginPath();
          c.ellipse(
            x + 17 * (1 - t),
            y * t,
            1 + r() * 3,
            6 + r() * 7,
            r() * 1.6 - 0.65,
            0,
            Math.PI * 2,
          );
          c.fill();
        }
        if (r() > 0.84 && x < w * 0.28) {
          for (let k = 0; k < 4; k++) {
            let xx = x + r() * 16 - 9,
              yy = y + r() * 14 - 5;
            c.fillStyle = ["#b280b9", "#6763c5", "#7a81d9", "#5354ac"][k];
            for (let j = 0; j < 5; j++) {
              let a = j * 1.256;
              c.beginPath();
              c.ellipse(xx + 2 * Math.cos(a), yy + 2 * Math.sin(a), 2, 1.5, a, 0, Math.PI * 2);
              c.fill();
            }
            c.fillStyle = "#fbd6a4";
            c.fillRect(xx, yy, 1.3, 1.3);
          }
        }
      }
      c.restore();
    }
    const dots = document.createDocumentFragment();
    for (let i = 0; i < 33; i++) {
      let p = document.createElement("i"),
        d = 0.8 + r() * 1.8;
      let x = (i % 2 === 0 ? 0.5 : 0) + r() * 0.5;
      if (i < 22) x = i % 2 === 0 ? r() * 0.12 : 1 - r() * 0.12;
      let y = i < 22 ? top * 0.89 + r() * (h - top * 0.89) : top * 0.64 + r() * top * 0.21;
      p.style.cssText =
        "top:" +
        y +
        "px;left:" +
        x * 100 +
        "%;width:" +
        d +
        "px;height:" +
        d +
        "px;animation-delay:" +
        -r() * 6 +
        "s;animation-duration:" +
        (3 + r() * 3) +
        "s";
      dots.append(p);
    }
    motes.replaceChildren(dots);
  }
  for (let i = 0; i < 40; i++) {
    const dot = document.createElement("i"),
      wave = i > 23;
    dot.className = wave ? "ripple" : "spark";
    dot.style.left = (wave ? 210 + ((i * 96) % 365) : 71 + ((i * 83) % 745)) + "px";
    dot.style.top = (wave ? 784 + ((i * 53) % 122) : 670 + ((i * 113) % 310)) + "px";
    if (wave) dot.style.width = 10 + ((i * 37) % 32) + "px";
    dot.style.animationDelay = -((i * 1.319) % 6) + "s";
    $(".skyfx").append(dot);
  }
  let pending = 0;
  const track = (e) => {
    if (
      root.dataset.still === "true" ||
      reduce.matches ||
      stacked ||
      e.pointerType !== "mouse" ||
      pending
    )
      return;
    pending = requestAnimationFrame(() => {
      pending = 0;
      const x = (e.clientX / innerWidth - 0.5) * -8,
        y = (e.clientY / innerHeight - 0.5) * -5;
      for (let [name, val] of Object.entries({ x, y, nx: x * 2.2, ny: y * 2.2 }))
        frame.style.setProperty("--" + name, val.toFixed(1) + "px");
    });
  };
  window.addEventListener("pointermove", track, { signal: life.signal });

  fit();
  const observer = new ResizeObserver(fit);
  observer.observe(land);

  return () => {
    observer.disconnect();
    life.abort();
    view.remove();
    cancelAnimationFrame(pending);
  };
}
