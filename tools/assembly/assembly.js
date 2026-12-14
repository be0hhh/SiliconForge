import { stamp } from './marks.js'
import * as T from 'three'
import { RoundedBoxGeometry } from 'three/examples/jsm/geometries/RoundedBoxGeometry.js'

// The skill cartridge is an editorial model of how an agent combines resources.
export function createAssembly(canvas) {
  const gl = canvas.getContext('webgl2', { alpha: true, antialias: true, powerPreference: 'low-power' })
  if (!gl) throw new Error('WebGL2 unavailable')
  const renderer = new T.WebGLRenderer({ canvas, context: gl, alpha: true, antialias: true })
  renderer.setClearColor(0xffffff, 0)
  const scene = new T.Scene()
  const camera = new T.OrthographicCamera(-4, 4, 4, -4, 0.08, 90)
  const groups = Array.from({ length: 4 }, () => {
    const g = new T.Group()
    scene.add(g)
    return g
  })
  const [plan, tools, knowledge, shell] = groups
  const tau = Math.PI * 2
  let seed = 761
  const rand = () => (seed = (1664525 * seed + 1013904223) >>> 0) / 4294967296
  const tex = (side, draw) => {
    const el = document.createElement('canvas')
    el.width = el.height = side
    draw(el.getContext('2d'), side)
    const m = new T.CanvasTexture(el)
    m.colorSpace = T.SRGBColorSpace
    m.anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy())
    return m
  }
  // Rectangular softboxes reflected in the machined edges. No remote HDR texture.
  const env = tex(512, (ctx, w) => {
    ctx.fillStyle = '#464145'
    ctx.fillRect(0, 0, w, w)
    ctx.fillStyle = '#bfc7d3'
    ctx.fillRect(0, 0, w, w * 0.49)
    ctx.fillStyle = '#ffffff'
    for (let [x, y, r, h] of [
      [0, 55, 124, 156],
      [142, 60, 82, 150],
      [282, 105, 30, 282],
      [347, 162, 125, 102],
      [330, 318, 170, 43],
    ]) {
      ctx.fillRect(x, y, r, h)
    }
    ctx.fillStyle = '#151413'
    ctx.fillRect(255, 62, 12, 322)
    ctx.fillRect(356, 80, 73, 91)
  })
  env.mapping = T.EquirectangularReflectionMapping
  scene.environment = env
  scene.environmentIntensity = 0.63
  scene.add(new T.HemisphereLight(0xfffcf5, 0xc3b7a0, 1.01))
  const key = new T.DirectionalLight(0xfff8ed, 2.22)
  key.position.set(-3.9, 7.5, 3.5)
  scene.add(key)
  const rim = new T.DirectionalLight(0xe3f2ff, 1.32)
  rim.position.set(4, 1, -5)
  scene.add(rim)
  const material = (color, metalness = 0.15, roughness = 0.53, map = null) =>
    new T.MeshStandardMaterial({ color, metalness, roughness, map })
  const space = material(0x181919, 0.15, 0.65),
    rib = material(0x29292b, 0.32, 0.52)
  const al = material(0xa3a5a4, 0.83, 0.29),
    steel = material(0xbfbfbf, 0.84, 0.28),
    ni = material(0xdedbd4, 0.74, 0.28)
  const gold = material(0xf2b84b, 0.78, 0.28),
    ground = material(0x101012, 0.18, 0.65)
  const orange = material(0xf94906, 0.4, 0.3),
    edge = material(0x9b270b, 0.48, 0.41),
    ceramic = material(0x776555, 0.18, 0.58)
  const stock = material(0xfdf9ec, 0.03, 0.68)
  const rect = (w, h, d, r = 0) => (r ? new RoundedBoxGeometry(w, h, d, 1, r) : new T.BoxGeometry(w, h, d))
  function add(g, geo, mat, x = 0, y = 0, z = 0) {
    const m = new T.Mesh(geo, mat)
    m.position.set(x, y, z)
    g.add(m)
    return m
  }
  const box = (g, m, x, y, z, w, h, d, r) => add(g, rect(w, h, d, r), m, x, y, z)
  const circle = (g, m, x, y, z, r, h) => add(g, new T.CylinderGeometry(r, r, h, 32), m, x, y, z)
  // Repeated machine parts share draw calls.
  function batch(g, geo, m, data) {
    const set = new T.InstancedMesh(geo, m, data.length)
    const item = new T.Object3D()
    data.forEach(([x, y, z, rot = 0], i) => {
      item.position.set(x, y, z)
      item.rotation.y = rot
      item.updateMatrix()
      set.setMatrixAt(i, item.matrix)
    })
    g.add(set)
  }
  const plane = (g, mat, x, y, z, w, d) => {
    const face = add(g, new T.PlaneGeometry(w, d), mat, x, y, z)
    face.rotation.x = -Math.PI / 2
    return face
  }
  function shadow(g, x, y, z, w, d, col, blur) {
    const t = tex(256, (c, s) => {
      c.filter = 'blur(' + blur + 'px)'
      c.fillStyle = '#17140d'
      c.fillRect(blur * 2, blur * 2, s - 4 * blur, s - 4 * blur)
    })
    const m = new T.MeshBasicMaterial({
      color: 0x0e0903,
      map: t,
      transparent: true,
      opacity: col,
      depthWrite: false,
    })
    plane(g, m, x, y, z, w, d)
    return m
  }
  const charcoal = '#1a1a19',
    ochre = '#ff5618',
    ivory = '#fbf8ec'
  const stripe = material(0xfa6123, 0.18, 0.38)
  const laminate = material(0xd5d2c9, 0.49, 0.47)
  const deck = material(0x343637, 0.62, 0.38)
  const ink = material(0x171819, 0.08, 0.54)
  const varnish = material(0xff5010, 0.1, 0.32)
  const flat = (g, x, y, z, w, d, paint, metal = 0.12, matte = 0.49, size = 1024) => {
    const t = tex(size, (ctx, n) => {
      ctx.scale(n / 1200, n / 800)
      paint(ctx)
    })
    return plane(g, material(0xffffff, metal, matte, t), x, y, z, w, d)
  }
  function text(c, value, x, y, px, weight = 700, color = charcoal) {
    c.font = weight + ' ' + px + 'px Arial'
    c.fillStyle = color
    c.fillText(value, x, y)
  }
  function symbol(c, x, y, s, color = charcoal) {
    c.save()
    c.fillStyle = color
    c.translate(x, y)
    c.scale(s / 100, s / 100)
    c.fill(new Path2D(stamp.symbol))
    c.restore()
  }
  function word(c, x, y, w, color = charcoal) {
    c.save()
    c.fillStyle = color
    c.translate(x, y)
    c.scale(w / stamp.width, w / stamp.width)
    c.fill(new Path2D(stamp.word))
    c.restore()
  }
  function lines(c, x, y, rows, w, thick = 6, step = 17, color = charcoal) {
    c.fillStyle = color
    for (let i = 0; i < rows; i++)
      c.fillRect(x, y + step * i, w * (i === rows - 1 ? 0.66 : 0.87 + rand() * 0.13), thick)
  }
  function screw(g, x, y, z, r = 0.078) {
    circle(g, ground, x, y, z, r * 1.24, 0.018)
    circle(g, steel, x, y + 0.011, z, r, 0.019)
    add(g, new T.CylinderGeometry(0.42 * r, 0.42 * r, 0.003, 6), ink, x, y + 0.022, z)
  }
  function ribs(g, m, x, y, z, n, w, h, d, pitch) {
    batch(
      g,
      rect(w, h, d, 0.005),
      m,
      Array.from({ length: n }, (_, i) => [x + (i - (n - 1) / 2) * pitch, y, z]),
    )
  }
  function face(g, x, y, z, w, d, paint) {
    const p = flat(g, x, y, z, w, d, paint, 0.18, 0.52, 512)
    p.rotation.x = 0
    return p
  }
  // Lower black archive tray. A plan, clipped in place, stays with the machine owner.
  shadow(plan, 0.16, -0.24, 0.12, 8.15, 5.4, 0.24, 23)
  shadow(plan, 0.06, -0.237, 0.05, 6.5, 4.22, 0.39, 14)
  shadow(plan, 0.01, -0.23, 0, 5.46, 3.58, 0.42, 8)
  box(plan, space, 0, -0.035, 0, 5.13, 0.367, 3.33, 0.12)
  box(plan, ink, 0, 0.14, 0, 5.06, 0.085, 3.25, 0.042)
  box(plan, deck, 0, 0.18, 0, 4.78, 0.046, 3.08, 0.021)
  for (const side of [-1, 1]) {
    box(plan, rib, 0, 0.224, side * 1.563, 4.83, 0.094, 0.114, 0.024)
    box(plan, space, 2.4 * side, 0.219, 0, 0.134, 0.091, 3.15, 0.034)
    for (const w of [-1, 1]) {
      screw(plan, 2.384 * side, 0.273, 1.446 * w)
      box(plan, al, 2.513 * side, 0.005, 1.1 * w, 0.133, 0.206, 0.35, 0.036)
      box(plan, ink, 2.579 * side, 0.005, 1.1 * w, 0.013, 0.06, 0.23, 0.006)
    }
    ribs(plan, ground, 1.76 * side, -0.018, 1.637, 12, 0.037, 0.152, 0.072, 0.073)
  }
  box(plan, laminate, 0, -0.03, 1.665, 2.22, 0.184, 0.048, 0.018)
  face(plan, 0, -0.03, 1.692, 2.1, 0.16, (c) => {
    c.fillStyle = '#c7c6be'
    c.fillRect(0, 0, 1200, 800)
    c.save()
    c.scale(1, 8.6)
    text(c, 'SILICONFORGE     /     WINDOWS', 48, 68, 64, 800)
    c.restore()
  })
  box(plan, ground, 0, 0.215, -0.02, 4.36, 0.038, 2.598, 0.015)
  box(plan, stock, 0, 0.254, -0.015, 3.96, 0.058, 2.46, 0.018)
  flat(plan, 0, 0.285, -0.015, 3.942, 2.446, (c) => {
    c.fillStyle = ivory
    c.fillRect(0, 0, 1200, 800)
    symbol(c, 77, 72, 90)
    text(c, 'PLAN', 207, 147, 82, 900)
    text(c, 'REVIEW', 842, 128, 39)
    c.fillRect(76, 194, 1048, 6)
    for (let i = 0; i < 4; i++) {
      const y = 250 + i * 112
      c.lineWidth = 5
      c.strokeStyle = charcoal
      c.strokeRect(122, y, 57, 57)
      if (i < 2) {
        c.strokeStyle = ochre
        c.lineWidth = 12
        c.beginPath()
        c.moveTo(127, y + 22)
        c.lineTo(150, y + 45)
        c.lineTo(197, y - 11)
        c.stroke()
      }
      lines(c, 222, y + 7, 2, 510 - i * 40, 12, 27)
      c.fillStyle = i === 2 ? ochre : charcoal
      c.fillRect(945, y, 142, 53)
    }
  })
  box(plan, al, -1.93, 0.308, 0, 0.222, 0.055, 1.09, 0.026)
  box(plan, steel, -1.96, 0.341, 0, 0.083, 0.016, 1.012, 0.004)
  box(plan, orange, 2.127, 0.276, 0.76, 0.278, 0.087, 0.83, 0.025)
  ribs(plan, edge, 2.127, 0.321, 0.76, 5, 0.019, 0.014, 0.56, 0.044)
  // Test equipment. A knurled wheel, probe sockets and a scope trace use different materials.
  box(tools, steel, 0, -0.04, 0, 4.95, 0.174, 3.175, 0.077)
  box(tools, deck, 0, 0.045, 0, 4.9, 0.125, 3.097, 0.058)
  box(tools, space, 0, 0.099, 0, 4.78, 0.06, 3.01, 0.022)
  for (const j of [-1, 1]) for (const i of [-1, 1]) screw(tools, i * 2.25, 0.137, j * 1.353, 0.062)
  for (const i of [-1, 1]) {
    box(tools, ground, 2.44 * i, 0.032, 0, 0.11, 0.175, 0.95, 0.024)
    box(tools, ni, 2.482 * i, 0.082, 0, 0.061, 0.038, 0.9, 0.014)
  }
  box(tools, ground, -0.89, 0.155, -0.095, 2.477, 0.095, 1.91, 0.045)
  box(tools, al, -0.89, 0.192, -0.095, 2.369, 0.055, 1.816, 0.025)
  const channels = document.documentElement.lang === 'ru'
    ? ['СИСТЕМА', 'ИГРЫ', 'ВВОД', 'СЕТЬ', 'СБОИ', 'ОХЛАЖДЕНИЕ', 'BIOS']
    : ['SYSTEM', 'GAMES', 'INPUT', 'NETWORK', 'CRASHES', 'COOLING', 'BIOS']
  function drawTrace(c, channel) {
    const peak = [670, 325, 720, 510, 880, 450, 630][channel]
    const frequency = [0.026, 0.051, 0.016, 0.08, 0.031, 0.009, 0.038][channel]
    c.fillStyle = '#101811'
    c.fillRect(0, 0, 1200, 800)
    c.strokeStyle = '#495245'
    c.lineWidth = 2
    for (let i = 0; i < 15; i++) {
      c.beginPath()
      c.moveTo(40 + i * 80, 111)
      c.lineTo(40 + i * 80, 753)
      c.stroke()
    }
    for (let i = 0; i <= 8; i++) {
      c.beginPath()
      c.moveTo(40, 111 + i * 80)
      c.lineTo(1160, 111 + i * 80)
      c.stroke()
    }
    c.beginPath()
    for (let x = 39; x < 1161; x++) {
      const t = x - peak
      const y =
        430 +
        Math.sin(x * (0.011 + 0.002 * channel)) * 54 +
        Math.sin(x * (0.078 - 0.008 * channel)) * 34 +
        Math.sin(x * frequency) * 222 * Math.exp(-(t * t) / (29000 + 9900 * channel))
      c.lineTo(x, y)
    }
    c.strokeStyle = '#ff692b'
    c.lineWidth = 17
    c.stroke()
    // Keep the readout on the near edge, clear of the guide tray above.
    c.fillStyle = '#101811'
    c.fillRect(0, 640, 1200, 160)
    text(c, channels[channel], 42, 762, 92, 700, ivory)
    for (let i = 0; i < 7; i++) {
      c.fillStyle = i === channel ? ochre : '#85857d'
      c.fillRect(777 + 55 * i, 691, 43, 57)
    }
  }
  const trace = flat(tools, -0.89, 0.222, -0.095, 2.3, 1.723, c => drawTrace(c, 0))
  const keys = []
  function keycap(group, token, x, y, z, panel) {
    const cap = panel
      ? box(group, laminate.clone(), x, y, z, 0.322, 0.125, 0.096, 0.022)
      : box(group, laminate.clone(), x, y, z, 0.282, 0.116, 0.268, 0.036)
    cap.userData.control = token
    keys.push({ cap, token, panel, rest: panel ? z : y })
  }
  box(tools, ink, -0.89, 0.142, 1.145, 2.55, 0.046, 0.39, 0.023)
  for (let k = 0; k < 7; k++) {
    keycap(tools, 'case:' + k, -0.89 + (k - 3) * 0.355, 0.206, 1.145, false)
  }
  const px = 1.354,
    pz = -0.25
  circle(tools, ground, px, 0.15, pz, 0.82, 0.075)
  const ring = circle(tools, ni.clone(), px, 0.198, pz, 0.774, 0.037)
  const dial = new T.Group()
  tools.add(dial)
  ring.userData.control = dial.userData.control = 'dial'
  circle(dial, space, 0, 0.281, 0, 0.682, 0.158)
  let teeth = []
  for (let i = 0; i < 48; i++) {
    let a = (tau * i) / 48
    teeth.push([Math.sin(a) * 0.68, 0.283, Math.cos(a) * 0.68, a])
  }
  batch(dial, rect(0.032, 0.143, 0.042, 0.006), rib, teeth)
  circle(dial, rib, 0, 0.366, 0, 0.656, 0.026)
  circle(dial, space, 0, 0.38, 0, 0.602, 0.015)
  box(dial, stripe, 0, 0.39, -0.395, 0.106, 0.018, 0.435, 0.009)
  for (let i = 0; i < 3; i++) {
    const x = 0.83 + i * 0.51
    circle(tools, i === 1 ? stripe : ni, x, 0.159, 0.94, 0.17, 0.084)
    circle(tools, ink, x, 0.208, 0.94, 0.099, 0.023)
  }
  ribs(tools, space, -1.12, -0.026, 1.589, 20, 0.049, 0.082, 0.016, 0.094)
  box(tools, orange, 1.34, -0.012, 1.596, 1.28, 0.091, 0.026, 0.013)
  // A fanned reference manual, insert tabs, a video strip and two discussion slips.
  box(knowledge, laminate, 0, -0.106, 0, 4.984, 0.156, 3.186, 0.071)
  box(knowledge, space, 0, -0.023, 0, 4.79, 0.057, 2.965, 0.026)
  box(knowledge, stock, 0, 0.025, 0.02, 4.56, 0.064, 2.734, 0.018)
  for (let i = 0; i < 6; i++) {
    box(knowledge, i % 2 ? stock : laminate, 0, 0.061 + i * 0.009, 0.006, 4.535, 0.009, 2.76, 0.003)
  }
  flat(knowledge, 0, 0.119, 0, 4.52, 2.72, (c) => {
    c.fillStyle = ivory
    c.fillRect(0, 0, 1200, 800)
    c.fillStyle = '#c7c1b0'
    c.fillRect(593, 0, 15, 800)
    text(c, 'PC', 70, 174, 132, 900)
    text(c, 'GUIDE', 70, 239, 67, 800)
    for (let j = 0; j < 5; j++) {
      c.fillStyle = j === 1 ? ochre : charcoal
      c.fillRect(70 + 70 * j, 285, 63, 21)
    }
    lines(c, 70, 347, 11, 412, 9, 26)
    lines(c, 70, 680, 3, 229)
    lines(c, 670, 72, 22, 455, 11, 28)
    c.fillStyle = ochre
    c.fillRect(1060, 704, 76, 33)
    symbol(c, 448, 86, 80)
  })
  box(knowledge, stripe, -2.32, 0.06, -0.78, 0.21, 0.031, 0.58, 0.014)
  box(knowledge, stripe, -2.32, 0.06, -0.113, 0.21, 0.031, 0.58, 0.014)
  box(knowledge, ink, -2.32, 0.06, 0.554, 0.21, 0.031, 0.58, 0.014)
  for (let i = 0; i < 3; i++) box(knowledge, al, -0.019, 0.141, (i - 1) * 0.84, 0.34, 0.037, 0.04, 0.017)
  const film = new T.Group()
  knowledge.add(film)
  film.rotation.y = -0.115
  film.position.set(1.07, 0.141, -0.419)
  box(film, ground, 0, 0.012, 0, 1.9, 0.047, 1.273, 0.018)
  flat(film, 0, 0.038, 0, 1.895, 1.263, (c) => {
    c.fillStyle = '#171819'
    c.fillRect(0, 0, 1200, 800)
    for (let j = 0; j < 2; j++)
      for (let i = 0; i < 14; i++) {
        c.fillStyle = ivory
        c.fillRect(36 + i * 82, 32 + j * 685, 49, 51)
      }
    // A technical animation frame printed on the filmstrip.
    c.strokeStyle = '#171819'
    c.lineWidth = 36
    c.lineJoin = 'round'
    for (let plate = 2; plate >= 0; plate--) {
      const y = 252 + plate * 148
      c.fillStyle = plate === 0 ? ochre : ivory
      c.beginPath()
      c.moveTo(600, y - 134)
      c.lineTo(974, y)
      c.lineTo(600, y + 134)
      c.lineTo(226, y)
      c.closePath()
      c.stroke()
      c.fill()
    }
  })
  const slips = []
  for (let i = 0; i < 2; i++) {
    const slip = new T.Group()
    knowledge.add(slip)
    slips.push(slip)
    slip.position.set(1.12 - i * 0.295, 0.174 + i * 0.052, 0.691 + i * 0.126)
    slip.rotation.y = i === 1 ? 0.155 : -0.08
    box(slip, i ? stock : ni, 0, 0, 0, 1.87, 0.044, 0.642, 0.021)
    flat(
      slip,
      0,
      0.023,
      0,
      1.861,
      0.634,
      (c) => {
        c.fillStyle = i ? '#ffbd72' : '#bcbbb3'
        c.fillRect(0, 0, 1200, 800)
        c.fillStyle = charcoal
        c.beginPath()
        c.ellipse(150, 335, 73, 153, 0, 0, tau)
        c.fill()
        lines(c, 286, 175, 3, 747, 58, 147)
      },
      0.02,
      0.63,
      512,
    )
  }
  // A single tool cartridge. The nested lip closes over all internal trays.
  box(shell, ground, 0, -0.18, 0, 5.022, 0.105, 3.245, 0.048)
  box(shell, edge, 0, -0.111, 0, 5.128, 0.102, 3.357, 0.044)
  box(shell, orange, 0, 0.075, 0, 5.124, 0.367, 3.341, 0.158)
  box(shell, orange, 0, 0.155, 0, 4.936, 0.245, 3.167, 0.119)
  for (let x of [-1, 1]) {
    for (let z of [-1, 1]) screw(shell, x * 2.206, 0.286, z * 1.333, 0.084)
    box(shell, ink, x * 2.54, 0.063, -0.36, 0.073, 0.193, 1.441, 0.034)
    for (let k = -4; k <= 4; k++)
      box(shell, rib, 2.577 * x, 0.068, k * 0.141 - 0.36, 0.026, 0.134, 0.052, 0.006)
  }
  for (let i = -1; i <= 1; i += 2) ribs(shell, edge, 1.767 * i, 0.086, 1.644, 9, 0.039, 0.142, 0.058, 0.092)
  box(shell, ink, 0, 0.067, 1.67, 2.23, 0.251, 0.064, 0.028)
  const panelLayers = [-1, 3, 2, 1, 0]
  panelLayers.forEach((layer, n) =>
    keycap(shell, 'layer:' + layer, (n - 2) * 0.415, 0.067, 1.737, true),
  )
  const logo = flat(
    shell,
    0,
    0.2784,
    0,
    4.174,
    2.96,
    (c) => {
      c.fillStyle = '#f84c0c'
      c.fillRect(0, 0, 1200, 800)
      for (let i = 0; i < 26000; i++) {
        c.fillStyle = 'rgba(127,54,23,' + rand() * 0.3 + ')'
        c.fillRect(rand() * 1200, rand() * 800, 1.6, 1.6)
      }
      c.fillStyle = charcoal
      c.fillRect(45, 58, 1110, 5)
      c.fillRect(45, 739, 1110, 5)
      symbol(c, 47, 116, 272)
      word(c, 40, 469, 1110)
      text(c, 'PC', 958, 190, 96, 800)
      text(c, 'AGENT SKILL', 944, 241, 30, 700)
      for (let i = 0; i < 22; i++) c.fillRect(942 + i * 9.8, 314, 4.6, 38)
    },
    0.18,
    0.58,
  )
  // Thin black seals close the sides when the individual modules are nested.
  for (let [group, top, height] of [
    [tools, -0.194, 0.164],
    [knowledge, -0.269, 0.186],
    [shell, -0.28, 0.1],
  ]) {
    for (let side of [-1, 1]) {
      box(group, space, 0, top, side * 1.56, 4.96, height, 0.061, 0.023)
      box(group, space, side * 2.44, top, 0, 0.071, height, 3.08, 0.024)
    }
  }
  for (let side of [-1, 1]) {
    for (let x of [-1.9, 1.9]) {
      box(shell, al, x, -0.128, side * 1.675, 0.218, 0.097, 0.04, 0.011)
    }
  }
  const guides = new T.Group()
  scene.add(guides)
  const guideMaterial = new T.LineDashedMaterial({
    color: 0x484941,
    transparent: true,
    depthWrite: false,
    dashSize: 0.015,
    gapSize: 0.016,
  })
  for (let x of [-2.234, 2.234])
    for (let z of [-1.365, 1.365]) {
      const geo = new T.BufferGeometry().setFromPoints([new T.Vector3(x, 0, z), new T.Vector3(x, 1, z)])
      const wire = new T.Line(geo, guideMaterial)
      wire.computeLineDistances()
      guides.add(wire)
    }
  const shadows = [
    shadow(plan, 0, 0.345, 0, 5.54, 3.77, 0.35, 14),
    shadow(tools, 0, 0.411, 0, 5.71, 3.83, 0.35, 20),
    shadow(knowledge, 0, 0.265, 0, 5.64, 3.85, 0.35, 17),
  ]
  const ray = new T.Raycaster(),
    target = new T.Vector3(),
    origin = new T.Vector3()
  const anchors = [
    [2.32, 0.22, 1.32],
    [1.34, 0.41, -0.24],
    [1.34, 0.22, -0.49],
    [2.22, 0.29, -1.33],
  ]
  let width, height
  let channel = 0, dialStart = 0, dialTarget = 0, dialSource = null, lidLiftOnPress = 0
  // The viewer supplies one finite impulse. No independent render loop or timers.
  function setControls({ scenario = channel, layer = -1, hover = null, pressed = null, pulse = 1 }) {
    const t = T.MathUtils.clamp(pulse, 0, 1)
    if (scenario !== channel && Number.isInteger(scenario) && scenario >= 0 && scenario < 7) {
      channel = scenario
      const map = trace.material.map
      drawTrace(map.image.getContext('2d'), channel)
      map.needsUpdate = true
      dialStart = dial.rotation.y
      dialSource = pressed
      const step = -channel * tau / 7 - dialStart
      dialTarget = dialStart + Math.atan2(Math.sin(step), Math.cos(step))
    }
    // A new button impulse must not replay the previous dial turn.
    if (t === 1 || pressed !== dialSource) dialStart = dialTarget
    const deflection = Math.sin(Math.PI * Math.min(1, t / 0.55)) ** 2
    const release = Math.sin(Math.PI * T.MathUtils.smoothstep(t, 0.55, 1))
    const stroke = t === 1 ? 0 : deflection - 0.12 * release
    const flash = pressed === 'cover' && t < 1 ? Math.sin(Math.PI * t) : 0
    lidLiftOnPress = 0.17 * flash
    shell.rotation.x = -0.044 * flash
    logo.material.emissive.setHex(0xff500d).multiplyScalar(0.14 * flash + (hover === 'cover' ? 0.065 : 0))
    dial.position.set(px, pressed === 'dial' ? -0.077 * stroke : 0, pz)
    const turn = T.MathUtils.smoothstep(t, 0, 0.78) + 0.023 * release
    dial.rotation.y = dialStart + (dialTarget - dialStart) * turn
    ring.material.emissive.setHex(0xff590c).multiplyScalar(hover === 'dial' ? 0.8 : 0)
    for (const { cap, panel, token, rest } of keys) {
      const selected = token === (panel ? 'layer:' + layer : 'case:' + channel)
      const hoverLift = hover === token ? 0.023 : 0
      const depth = pressed === token ? 0.062 * stroke : 0
      cap.position[panel ? 'z' : 'y'] = rest + hoverLift - depth
      const sweep = panel ? flash * Math.exp(-((cap.position.x - 2.5 * (t - 0.5)) ** 2) / 0.115) : 0
      cap.material.color.setHex(selected || hoverLift || sweep > 0.2 ? 0xff5410 : 0xd5d2c9)
      cap.material.emissive.setHex(0xff650d).multiplyScalar(
        (selected ? 0.45 : 0) + (hoverLift ? 0.59 : 0) + Math.max(0, depth) * 12 + 1.5 * sweep,
      )
    }
  }
  setControls({})
  function render(angle, elevation, fraction, zoom = 1, offset = 0, part = -1) {
    const w = canvas.clientWidth,
      h = canvas.clientHeight
    if (w < 2 || h < 2) return []
    if (width !== w || height !== h) {
      width = w
      height = h
      const density = Math.max(1, Math.min(2.2, 2200 / Math.max(w, h), window.devicePixelRatio * 1.45))
      renderer.setSize(Math.round(w * density), Math.round(h * density), false)
    }
    // Animate the gaps, not absolute tray positions. Each tray carries those above
    // it, so the lid clears first and reversing the scroll retraces the same path.
    fraction = T.MathUtils.clamp(fraction, 0, 1)
    const lidGap = T.MathUtils.smoothstep(fraction, 0, 0.7)
    const bookGap = T.MathUtils.smoothstep(fraction, 0.15, 0.85)
    const toolGap = T.MathUtils.smoothstep(fraction, 0.3, 1)
    const toolsLift = 1.13 * toolGap
    const bookLift = toolsLift + 1.14 * bookGap
    const lidLift = bookLift + 1.45 * lidGap
    tools.position.y = 0.478 + toolsLift
    knowledge.position.y = 1.084 + bookLift
    shell.position.y = 1.57 + lidLift + lidLiftOnPress

    // The film and slips fan out only after the lid has lifted clear.
    const f = T.MathUtils.smoothstep(fraction, 0.18, 0.91)
    film.position.set(1.07 + 0.78 * f, 0.141 + 0.22 * f, -0.419 + 0.46 * f)
    film.rotation.y = -0.115 - 0.14 * f
    film.rotation.x = 0.13 * f
    slips[1].position.set(0.825 - 0.33 * f, 0.226 + 0.1 * f, 0.817 + 0.535 * f)
    slips[1].rotation.y = 0.155 + 0.112 * f
    slips[0].position.set(1.12 - 0.33 * f, 0.174 + 0.07 * f, 0.691 + 0.53 * f)
    const gaps = [toolGap, bookGap, lidGap]
    shadows.forEach((m, i) => (m.opacity = part >= 0 ? 0 : Math.max(0.023, 0.45 - gaps[i] * 0.43)))
    groups.forEach((group, i) => (group.visible = part < 0 || part === i))
    guideMaterial.opacity = 0.68 * T.MathUtils.smoothstep(lidGap, 0.15, 0.96)
    guides.visible = part < 0 && guideMaterial.opacity > 0
    guides.position.y = 0.22
    guides.scale.y = shell.position.y - 0.456
    // Follow physical stack height and move the softbox reflection across the bevels.
    const extension = lidLift / 3.72
    scene.environmentRotation.y = part >= 0 ? 0 : 0.42 * Math.sin(Math.PI * extension)
    const half =
      (part < 0 ? Math.max(6.84, ((5.93 + extension * 2.59) * w) / h) / zoom : Math.max(7.12, (6.37 * w) / h)) /
      2
    camera.left = -half
    camera.right = half
    camera.top = (half * h) / w
    camera.bottom = (-half * h) / w
    target.set(
      part === 2 ? 0.31 : 0,
      part < 0 ? 0.81 + extension * 1.82 - offset : groups[part].position.y + 0.09,
      part === 2 ? 0.19 : 0,
    )
    camera.position.setFromSphericalCoords(19, Math.PI / 2 - elevation, angle).add(target)
    camera.lookAt(target)
    camera.updateProjectionMatrix()
    renderer.render(scene, camera)
    return anchors.map(([x, y, z], i) => {
      origin.set(
        i === 2 ? film.position.x + 0.24 : x,
        i === 2 ? film.position.y + 0.01 : y,
        i === 2 ? film.position.z + 0.18 : z,
      ).applyMatrix4(groups[i].matrixWorld).project(camera)
      return [(origin.x + 1) * 50, (1 - origin.y) * 50]
    })
  }
  function hit(x, y) {
    ray.setFromCamera({ x: x * 2 - 1, y: 1 - y * 2 }, camera)
    return ray.intersectObjects(groups.filter(g => g.visible), true)
      .find(h => !h.object.material.transparent)?.object
  }
  function owner(obj) {
    while (obj && !groups.includes(obj)) obj = obj.parent
    return obj
  }
  // A direct hit wins. Pad the tiny controls in screen pixels only when the
  // pointer and the target are on the same visible surface.
  function controlAt(x, y) {
    let obj = hit(x, y)
    const group = owner(obj)
    while (obj && obj !== group) {
      if (obj.userData.control) return obj.userData.control
      obj = obj.parent
    }
    if (group && group !== tools && group !== shell) return null
    const front = ray.ray.direction.z < -0.075
    let candidate, centerX, centerY
    let nearest = 14 ** 2
    for (const key of keys) {
      if (!key.cap.parent.visible || (group && key.cap.parent !== group) || (key.panel && !front)) continue
      origin.set(0, key.panel ? 0 : 0.058, key.panel ? 0.048 : 0)
        .applyMatrix4(key.cap.matrixWorld).project(camera)
      const u = (origin.x + 1) / 2, v = (1 - origin.y) / 2
      const distance = ((x - u) * width) ** 2 + ((y - v) * height) ** 2
      if (distance < nearest) {
        nearest = distance
        candidate = key
        centerX = u
        centerY = v
      }
    }
    return candidate && hit(centerX, centerY) === candidate.cap ? candidate.token : null
  }
  return { render, setControls, controlAt, pick: (x, y) => groups.indexOf(owner(hit(x, y))) }
}
