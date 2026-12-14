;(function () {
  const canvas = document.querySelector('canvas')
  const scene = document.querySelector('.scene')
  const sheet = document.querySelector('.hero')
  const language = document.querySelector('.language')
  const destination = language.getAttribute('href')
  const { searchParams } = new URL(location.href)
  const names = ['plan', 'tools', 'guides', 'skill']
  const marks = [...document.querySelectorAll('.part')].reverse()
  const diagram = document.querySelector('.leaders')
  const notes = [
    sheet.querySelector('.reading article'),
    ...marks.map((button) => document.getElementById(button.getAttribute('aria-controls'))),
  ]
  const ru = document.documentElement.lang === 'ru'
  const firstTitle = notes[0].querySelector('h2')
  const firstBody = notes[0].querySelector('p')
  const startTitle = firstTitle.textContent
  let startBody = firstBody.textContent
  let packed = false
  function setPacked(closed) {
    if (closed === packed) return
    packed = closed
    firstTitle.textContent = closed ? (ru ? 'Всё в одном навыке' : 'One skill, ready to use') : startTitle
    firstBody.textContent = closed
      ? ru
        ? 'Опишите, что мешает работать. Агент проверит ПК, сохраняя текущие настройки.'
        : 'Describe what gets in the way. Your agent checks your PC without changing its settings.'
      : startBody
    sheet.classList.toggle('packed', closed)
    dialog.classList.toggle('packed', closed)
  }
  const controls = document.querySelector('.control')
  const reading = document.querySelector('.reading')
  const dialog = document.querySelector('dialog')
  const solo = document.querySelector('.solo')
  const originalLabel = solo.innerHTML
  const allLabel = document.documentElement.lang === 'ru' ? 'Показать всю сборку' : 'Show assembly'
  let isolated = false,
    storedFocus,
    previousTop = 0
  function inspectPart(only) {
    isolated = only && active !== -1 && Boolean(model)
    if (isolated && !dialog.open) toggle(true)
    sheet.classList.toggle('isolated', isolated)
    dialog.classList.toggle('isolated', isolated)
    solo.innerHTML = isolated ? allLabel : originalLabel
    if (isolated) animate([0.57, 0.91, 1, 1, 0], 410)
    else select(active)
  }
  solo.addEventListener('click', () => inspectPart(!isolated))
  const enlarge = document.querySelector('.enlarge')
  const front = document.querySelector('.spread')
  function toggle(enter) {
    if (enter) previousTop = window.scrollY
    const parent = enter ? front : sheet
    parent.append(scene, reading, controls)
    if (enter) {
      storedFocus = isolated ? solo : enlarge
      dialog.showModal()
    } else {
      if (isolated) inspectPart(false)
      const returnTo = storedFocus?.hidden ? enlarge : storedFocus
      const restore = () => {
        window.scrollTo({ top: previousTop, behavior: 'instant' })
        returnTo.focus({ preventScroll: true })
        const r = returnTo.getBoundingClientRect()
        if (r.top < 0 || r.bottom > innerHeight)
          returnTo.scrollIntoView({ block: 'nearest', behavior: 'instant' })
      }
      restore()
      requestAnimationFrame(restore)
    }
    requestAnimationFrame(draw)
  }
  enlarge.addEventListener('click', () => toggle(true))
  dialog.querySelector('.dismiss').addEventListener('click', () => dialog.close())
  dialog.addEventListener('close', () => toggle(false))
  const slider = document.querySelector('[type=range]')
  const reduced = matchMedia('(prefers-reduced-motion: reduce)')
  const initial = [0.61, 0.395, 1, 1, 0]
  let active = -1,
    model = null,
    state = initial.slice(),
    frame,
    drag
  const labels = names.map((_, i) => {
    const svg = 'http://www.w3.org/2000/svg'
    const path = document.createElementNS(svg, 'path')
    const point = document.createElementNS(svg, 'circle')
    diagram.append(path, point)
    return { path, point }
  })
  function sync() {
    const params = new URLSearchParams()
    const selected = document.querySelector('[data-case][aria-pressed=true]')
    if (selected && selected.dataset.case !== 'all') params.set('case', selected.dataset.case)
    if (active !== -1) params.set('layer', names[active])
    if (state[2] !== 1) params.set('space', Math.round(state[2] * 100))
    params.set('lang', language.hreflang)
    language.href = destination + '?' + params + location.hash
  }
  document.addEventListener('casechange', sync)
  window.addEventListener('hashchange', sync)
  function annotate(points) {
    const width = scene.clientWidth,
      height = scene.clientHeight
    const small = matchMedia('(max-width: 820px)').matches || (dialog.open && innerHeight < 551)
    diagram.setAttribute('viewBox', '0 0 ' + width + ' ' + height)
    const visible =
      !isolated &&
      !small &&
      state[2] > 0.84 &&
      Math.abs(state[0] - 0.61) < 0.85 &&
      state[3] < 1.2 &&
      state[1] < 0.68
    diagram.style.visibility = visible ? 'visible' : 'hidden'
    if (!visible) return
    const bounds = canvas.getBoundingClientRect(),
      box = scene.getBoundingClientRect()
    points.forEach(([px, py], i) => {
      const startX = bounds.left - box.left + (px / 100) * bounds.width
      const startY = bounds.top - box.top + (py / 100) * bounds.height
      const b = marks[i].querySelector('span').getBoundingClientRect()
      const endX = b.left - box.left + 4,
        endY = b.top - box.top + b.height / 2
      const { path, point } = labels[i]
      point.setAttribute('cx', startX)
      point.setAttribute('cy', startY)
      point.setAttribute('r', i === active ? 5.5 : 3.6)
      point.classList.toggle('lit', i === active)
      path.classList.toggle('lit', i === active)
      path.setAttribute(
        'd',
        'M' + startX + ' ' + startY + ' L' + (endX - Math.min(51, b.width * 0.42)) + ' ' + endY + ' H' + endX,
      )
    })
  }
  const still = document.querySelector('.still')
  const initialSources = still.srcset
  function draw() {
    setPacked(state[2] < 0.13 && active === -1)
    if (model) annotate(model.render(...state, isolated ? active : -1))
    else {
      const k = Math.round(state[2] * 4)
      if (k !== 4) still.removeAttribute('srcset')
      else if (!still.srcset) still.srcset = initialSources
      const url = k === 4 ? '/kit.webp' : '/phase-' + k + '.webp'
      if (still.getAttribute('src') !== url) still.src = url
      if (k === 4) {
        const b = canvas.getBoundingClientRect(),
          size = Math.min(b.width, b.height)
        annotate(
          [
            [63.444, 86.998],
            [64.505, 59.209],
            [68.62, 44.36],
            [80.3, 18.86],
          ].map(([x, y]) => [50 + ((x - 50) * size) / b.width, 50 + ((y - 50) * size) / b.height]),
        )
      } else diagram.style.visibility = 'hidden'
    }
    slider.value = Math.round(state[2] * 100)
  }
  function animate(next, duration = 620) {
    if (!model) {
      state = next
      draw()
      sync()
      return
    }
    cancelAnimationFrame(frame)
    const start = performance.now(),
      from = state.slice()
    function tick(now) {
      let t = reduced.matches ? 1 : Math.min(1, (now - start) / duration)
      let alpha = 1 - (1 - t) ** 4 * (1 + 4 * t)
      state = next.map((v, i) => from[i] + (v - from[i]) * alpha)
      draw()
      if (t < 1) frame = requestAnimationFrame(tick)
      else {
        state = next
        sync()
      }
    }
    tick(start)
  }
  function select(index, move = true) {
    active = index
    if (index < 0 && isolated) {
      isolated = false
      dialog.classList.remove('isolated')
      sheet.classList.remove('isolated')
      solo.innerHTML = originalLabel
    }
    solo.hidden = index < 0 || !model
    document.querySelector('.clear').hidden = index < 0
    if (index >= 0 && move && !dialog.open && innerWidth <= 820) {
      requestAnimationFrame(() => {
        const note = reading.getBoundingClientRect()
        if (note.bottom > innerHeight - 12)
          window.scrollBy({
            top: note.bottom - innerHeight + 18,
            behavior: reduced.matches ? 'instant' : 'smooth',
          })
      })
    }
    notes.forEach((n, i) => (n.hidden = i !== index + 1))
    marks.forEach((m, i) => m.setAttribute('aria-pressed', String(index === i)))
    if (move) {
      // Focus vertically without changing the orbit around the processor.
      let a = initial.slice()
      if (Math.abs(state[0] - 0.61) > Math.PI)
        state[0] = 0.61 + Math.atan2(Math.sin(state[0] - 0.61), Math.cos(state[0] - 0.61))
      if (index >= 0) {
        a[0] = [0.47, 0.75, 0.33, 0.88][index]
        a[1] = isolated ? 0.91 : [0.39, 0.36, 0.42, 0.53][index]
        a[3] = 1.012
        a[4] = [0.1, 0.04, -0.04, -0.09][index]
      }
      animate(a)
    }
    sync()
  }
  for (const [i, m] of marks.entries()) m.addEventListener('click', () => select(active === i ? -1 : i))
  document.querySelector('.clear').addEventListener('click', () => {
    const last = marks[active]
    select(-1)
    if (last) last.focus({ preventScroll: true })
  })
  document.querySelector('.parts').hidden = false
  const param = searchParams.get('layer')
  select(names.indexOf(param), false)

  const clamp = (n, a, b) => Math.min(b, Math.max(a, n))
  function interactive() {
    model = ForgeViewer.createAssembly(canvas)
    controls.hidden = false
    enlarge.hidden = false
    solo.hidden = active < 0
    canvas.removeAttribute('aria-hidden')
    canvas.tabIndex = 0
    draw()
    scene.classList.add('live')
    canvas.addEventListener('webglcontextlost', () => {
      cancelAnimationFrame(frame)
      simple()
    })

    const rotate = (amount) => animate([state[0] + amount, state[1], state[2], 1, 0], 380)
    document.querySelector('[data-rotate="-1"]').onclick = () => rotate(-Math.PI / 4)
    document.querySelector('[data-rotate="1"]').onclick = () => rotate(Math.PI / 4)
    document.querySelector('[data-home]').onclick = () => select(-1)
    document.querySelector('[data-fold]').onclick = () => {
      select(-1, false)
      animate([0.63, 0.77, 0, 1, 0], 1140)
    }
    document.querySelector('[data-open]').onclick = () => {
      select(-1, false)
      animate(initial.slice(), 900)
    }
    slider.addEventListener('input', () => {
      cancelAnimationFrame(frame)
      if (active !== -1) select(-1, false)
      state[2] = Number(slider.value) * 0.01
      state[3] = 1
      state[4] = 0
      draw()
      sync()
    })
    canvas.addEventListener('keydown', (event) => {
      if (event.key === 'Home') select(-1)
      else if (event.key === 'ArrowLeft') rotate(-0.32)
      else if (event.key === 'ArrowRight') rotate(0.32)
      else if (['ArrowUp', 'ArrowDown'].includes(event.key))
        animate([
          state[0],
          clamp(state[1] + (event.key === 'ArrowUp' ? 0.13 : -0.13), 0.24, 1.17),
          state[2],
          1,
          0,
        ])
      else return
      event.preventDefault()
    })

    sync()
  }
  function simple() {
    model = null
    startBody = ru
      ? 'Выберите слой или соберите картридж. Модель не сканирует ваш ПК.'
      : 'Pick a layer or assemble the cartridge. This illustration never scans your PC.'
    if (!packed) firstBody.textContent = startBody
    controls.hidden = false
    solo.hidden = true
    document.querySelector('.orientation').hidden = true
    slider.step = 25
    document.querySelector('.toolbar span').hidden = true
    canvas.setAttribute('aria-hidden', 'true')
    canvas.tabIndex = -1
    scene.classList.remove('live')
    if (isolated) inspectPart(false)
    draw()
  }
  // Progressive enhancement: operate the layout using small local views, then
  // allocate a WebGL context and compile shaders only on interaction.
  let ready
  function loadModel() {
    if (!ready)
      ready = new Promise((resolve) => {
        const script = document.createElement('script')
        script.src = '/assembly.min.js'
        script.onload = () => {
          try {
            interactive()
          } catch {
            simple()
          }
          resolve()
        }
        script.onerror = () => {
          simple()
          resolve()
        }
        document.head.append(script)
      })
    return ready
  }
  const fraction = Number(searchParams.get('space'))
  if (searchParams.has('space') && fraction >= 0 && fraction <= 100) state[2] = fraction * 0.01
  controls.hidden = false
  enlarge.hidden = false
  const stage = scene.querySelector('.stage')
  for (const area of [scene, controls]) {
    for (const event of ['pointermove', 'pointerdown', 'focusin', 'keydown'])
      area.addEventListener(event, loadModel, { once: true, passive: true })
  }
  stage.addEventListener('pointerdown', (e) => {
    if (!e.isPrimary || e.button !== 0) return
    cancelAnimationFrame(frame)
    loadModel()
    stage.setPointerCapture(e.pointerId)
    drag = { x: e.clientX, y: e.clientY, a: state[0], b: state[1], moved: false }
  })
  stage.addEventListener('pointermove', (e) => {
    if (!drag || !e.isPrimary) return
    const x = e.clientX - drag.x,
      y = e.clientY - drag.y
    if (Math.abs(x) + Math.abs(y) < 5 && !drag.moved) return
    drag.moved = true
    state = [
      drag.a - (x * 5) / canvas.clientWidth,
      clamp(drag.b + (y * 1.9) / canvas.clientWidth, 0.24, 1.17),
      state[2],
      1,
      0,
    ]
    cancelAnimationFrame(frame)
    frame = requestAnimationFrame(draw)
  })
  stage.addEventListener('pointerup', async (e) => {
    if (!drag || !e.isPrimary) return
    const tap = !drag.moved
    drag = null
    if (tap) {
      await loadModel()
      if (!model) return
      const r = canvas.getBoundingClientRect()
      const picked = model.pick((e.clientX - r.left) / r.width, (e.clientY - r.top) / r.height)
      if (picked >= 0) select(picked === active ? -1 : picked)
    }
  })
  stage.addEventListener('lostpointercapture', () => (drag = null))
  for (const btn of document.querySelectorAll('.orientation button')) {
    btn.addEventListener('click', async () => {
      if (model) return
      await loadModel()
      if (model) btn.onclick()
    })
  }
  slider.addEventListener('input', () => {
    if (model) return
    loadModel()
    select(-1, false)
    state[2] = Number(slider.value) / 100
    draw()
    sync()
  })
  document.querySelector('[data-fold]').onclick = async () => {
    await loadModel()
    select(-1, false)
    animate([0.63, 0.77, 0, 1, 0], 1140)
  }
  document.querySelector('[data-open]').onclick = async () => {
    await loadModel()
    select(-1, false)
    animate(initial.slice(), 980)
  }
  new ResizeObserver(draw).observe(scene)
  document.fonts.ready.then(draw)
  window.addEventListener('pageshow', sync)
  draw()
  sync()
})()
