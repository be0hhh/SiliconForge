;(function () {
  const canvas = document.querySelector('canvas')
  const scene = document.querySelector('.scene')
  const sheet = document.querySelector('.hero')
  const story = document.querySelector('.assembly-story')
  const panel = document.querySelector('.assembly-frame')
  const header = panel.querySelector('header')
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
  const sound = window.ForgeSound
  const firstTitle = notes[0].querySelector('h2')
  const firstBody = notes[0].querySelector('p')
  const startTitle = firstTitle.textContent
  const startBody = firstBody.textContent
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
  solo.addEventListener('click', () => {
    sound?.play('layer', isolated ? -3 : 3)
    inspectPart(!isolated)
  })
  const enlarge = document.querySelector('.enlarge')
  const front = document.querySelector('.spread')
  let openRequest = false
  function toggle(enter, trigger = enlarge) {
    stopMotion()
    if (enter) {
      previousTop = window.scrollY
      sheet.style.height = sheet.offsetHeight + 'px'
      front.append(scene, reading, controls)
      loadModel()
      storedFocus = isolated ? solo : trigger
      dialog.showModal()
    } else {
      sheet.append(scene, reading)
      sheet.style.removeProperty('height')
      if (isolated) inspectPart(false)
      const returnTo = storedFocus?.hidden ? enlarge : storedFocus
      const restore = () => {
        if (openRequest) return
        window.scrollTo({ top: previousTop, behavior: 'instant' })
        returnTo.focus({ preventScroll: true })
        const r = returnTo.getBoundingClientRect()
        if (r.top < 0 || r.bottom > innerHeight)
          returnTo.scrollIntoView({ block: 'nearest', behavior: 'instant' })
      }
      restore()
      requestAnimationFrame(() => {
        if (openRequest) {
          openRequest = false
          goToRequest()
        } else restore()
      })
      if (active < 0 && motionEnabled) followScroll()
    }
    requestAnimationFrame(draw)
  }
  enlarge.addEventListener('click', () => {
    sound?.play('layer', 3)
    toggle(true)
  })
  const closeup = document.querySelector('.method .cartridge')
  closeup.disabled = false
  closeup.addEventListener('click', async () => {
    sound?.play('open')
    select(-1, false)
    toggle(true, closeup)
    await loadModel()
    if (dialog.open && storedFocus === closeup) animate(initial.slice(), 680)
  })
  dialog.querySelector('.dismiss').addEventListener('click', () => {
    sound?.play('layer', -3)
    dialog.close()
  })
  dialog.addEventListener('close', () => toggle(false))
  const slider = document.querySelector('[type=range]')
  const reduced = matchMedia('(prefers-reduced-motion: reduce)')
  const motion = document.querySelector('.motion')
  const motionKey = 'siliconforge.motion'
  let optedIn = false
  try {
    optedIn = localStorage.getItem(motionKey) === 'on'
  } catch {
    // Use the browser setting if storage is blocked.
  }
  let motionEnabled
  const initial = [0.61, 0.395, 1, 1, 0]
  const closed = [-0.23, 1.04, 0, 1, 0]
  const clamp = (n, a, b) => Math.min(b, Math.max(a, n))
  function smoothstep(x, lo = 0, hi = 1) {
    const t = clamp((x - lo) / (hi - lo), 0, 1)
    return t * t * (3 - 2 * t)
  }
  const fraction = Number(searchParams.get('space'))
  let customSpace = searchParams.has('space') && fraction >= 0 && fraction <= 100
  let active = -1,
    model = null,
    state = initial.slice(),
    frame,
    drag
  const labels = names.map((_, i) => {
    const svg = 'http://www.w3.org/2000/svg'
    const path = document.createElementNS(svg, 'path')
    const point = document.createElementNS(svg, 'circle')
    path.setAttribute('pathLength', '1')
    path.setAttribute('stroke-dasharray', '1')
    diagram.append(path, point)
    return { path, point }
  })
  function sync() {
    const params = new URLSearchParams()
    const selected = document.querySelector('[data-case][aria-pressed=true]')
    if (selected && selected.dataset.case !== 'all') params.set('case', selected.dataset.case)
    if (active !== -1) params.set('layer', names[active])
    if (customSpace) params.set('space', Math.round(state[2] * 100))
    params.set('lang', language.hreflang)
    language.href = destination + '?' + params + location.hash
  }
  document.addEventListener('casechange', sync)
  window.addEventListener('hashchange', sync)

  // The seven instrument keys and the list of examples share one selection.
  const questions = [...document.querySelectorAll('[data-case]')]
  const currentCase = () => questions.findIndex((q) => q.getAttribute('aria-pressed') === 'true')
  const instrument = { scenario: currentCase(), layer: -1, hover: null, pressed: null, pulse: 1 }
  const toolNote = document.querySelector('#layer-tools p')
  const toolDescription = toolNote.textContent
  const requestLink = document.createElement('a')
  requestLink.className = 'instrument-link'
  requestLink.href = '#cases'
  function goToRequest() {
    const button = questions[instrument.scenario]
    const field = button.offsetWidth ? button : document.querySelector('.mobile-case')
    field.focus({ preventScroll: true })
    if (location.hash !== '#cases') location.hash = 'cases'
    else document.querySelector('#cases').scrollIntoView()
  }
  requestLink.addEventListener('click', (event) => {
    event.preventDefault()
    if (!dialog.open) return goToRequest()
    openRequest = true
    dialog.close()
  })
  function nameOfCase(i) {
    return questions[i].textContent.trim()
  }
  function updateRequestLink() {
    const i = instrument.scenario
    requestLink.textContent = nameOfCase(i) + (ru ? ' · Открыть запрос ↘' : ' · View request ↘')
  }
  document.addEventListener('casechange', () => {
    instrument.scenario = currentCase()
    updateRequestLink()
    if (model && !instrument.pressed) draw()
  })
  let pressFrame
  function press(token) {
    cancelAnimationFrame(pressFrame)
    const start = performance.now()
    function sample(now) {
      const t = motionEnabled ? clamp((now - start) / 410, 0, 1) : 1
      instrument.pressed = t < 1 ? token : null
      instrument.pulse = t
      draw()
      if (t < 1 && model) pressFrame = requestAnimationFrame(sample)
    }
    sample(start)
  }
  function chooseCase(i, token) {
    sound?.play(token === 'dial' ? 'dial' : 'key', (i - 3) * 0.8)
    instrument.pressed = token
    questions[i].click()
    if (active !== 1) select(1, false)
    toolNote.replaceChildren(requestLink)
    press(token)
  }
  function activate(token, picked) {
    if (token === 'dial') return chooseCase((instrument.scenario + 1) % questions.length, token)
    if (token?.startsWith('case:')) return chooseCase(Number(token.slice(5)), token)
    if (token?.startsWith('layer:')) {
      const index = Number(token.slice(6))
      sound?.play('layer', index - 1)
      select(index, isolated || state[2] < 0.8 || index < 0)
      press(token)
    } else if (picked >= 0) {
      sound?.play(picked === 3 ? 'cover' : 'layer', picked === 3 ? 0 : picked - 1)
      select(picked === active ? -1 : picked)
      if (picked === 3) press('cover')
    }
  }
  function annotate(points) {
    const width = scene.clientWidth,
      height = scene.clientHeight
    const small = matchMedia('(max-width: 820px)').matches || (dialog.open && innerHeight < 551)
    diagram.setAttribute('viewBox', '0 0 ' + width + ' ' + height)
    const visible =
      !isolated &&
      !small &&
      state[2] > 0.42 &&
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
      const reveal = lineReveal(i)
      path.setAttribute('stroke-dashoffset', 1 - reveal)
      point.style.opacity = Math.min(1, 3 * reveal)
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
  const stacked = matchMedia('(max-width: 820px)')
  let hovered = -1
  function highlight(index) {
    if (hovered === index) return
    hovered = index
    marks.forEach((mark, i) => {
      mark.classList.toggle('pointed', i === index)
      labels[i].point.classList.toggle('pointed', i === index)
      labels[i].path.classList.toggle('pointed', i === index)
    })
  }
  function lineReveal(i) {
    if (dialog.open || !motionEnabled || active >= 0 || customSpace || stacked.matches) return 1
    const start = 0.51 + (3 - i) * 0.074
    return smoothstep(state[2], start, start + 0.24)
  }
  function draw() {
    setPacked(dialog.open && state[2] < 0.13 && active === -1)
    if (state[2] < 0.96) highlight(-1)
    // Reclaim the callouts' space as the cover closes.
    if (!dialog.open && !stacked.matches)
      stage.style.setProperty('--center-shift', 8 * (1 - smoothstep(state[2], 0.25, 0.85)) + '%')
    marks.forEach((mark, i) => {
      const fade = mark === document.activeElement ? 1 : smoothstep(lineReveal(i), 0.44, 1)
      mark.style.opacity = fade
      mark.style.visibility = fade === 0 ? 'hidden' : ''
    })
    if (model) {
      instrument.layer = active
      model.setControls(instrument)
      annotate(model.render(...state, isolated ? active : -1))
    } else {
      const k = Math.round(state[2] * 4)
      if (k !== 4 && still.srcset) still.removeAttribute('srcset')
      else if (k === 4 && !still.srcset) still.srcset = initialSources
      const url = k === 4 ? '/kit.webp?v=4' : '/phase-' + k + '.webp?v=4'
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
  let wheelTarget = null
  function stopMotion() {
    cancelAnimationFrame(frame)
    cancelAnimationFrame(scrollFrame)
    scrollFrame = 0
    wheelTarget = null
  }
  function animate(next, duration = 620, wheel = null) {
    stopMotion()
    if (!model && !wheel) {
      state = next
      draw()
      sync()
      return
    }
    wheelTarget = wheel
    const start = performance.now(),
      from = state.slice()
    function tick(now) {
      const t = !motionEnabled ? 1 : clamp((now - start) / duration, 0, 1)
      const alpha = wheel ? smoothstep(t) : 1 - (1 - t) ** 4 * (1 + 4 * t)
      state = next.map((v, i) => from[i] + (v - from[i]) * alpha)
      draw()
      if (t < 1) frame = requestAnimationFrame(tick)
      else {
        wheelTarget = null
        state = next
        sync()
      }
    }
    tick(start)
  }
  function select(index, move = true) {
    if (requestLink.isConnected) toolNote.textContent = toolDescription
    if (move) customSpace = false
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
            behavior: !motionEnabled ? 'instant' : 'smooth',
          })
      })
    }
    notes.forEach((n, i) => (n.hidden = i !== index + 1))
    marks.forEach((m, i) => m.setAttribute('aria-pressed', String(index === i)))
    if (move) {
      // Take the shortest orbit back to the cartridge's front face.
      let a = initial.slice()
      if (Math.abs(state[0] - 0.61) > Math.PI)
        state[0] = 0.61 + Math.atan2(Math.sin(state[0] - 0.61), Math.cos(state[0] - 0.61))
      if (index >= 0) {
        a[0] = [0.47, 0.75, 0.33, 0.88][index]
        a[1] = isolated ? 0.91 : [0.39, 0.36, 0.42, 0.53][index]
        a[3] = 1.012
        a[4] = [0.1, 0.04, -0.04, -0.09][index]
      }
      if (index < 0 && !dialog.open && motionEnabled) followScroll()
      else animate(a)
    }
    sync()
  }
  for (const [i, m] of marks.entries()) m.addEventListener('click', () => {
    sound?.play('layer', active === i ? -3 : i - 1)
    select(active === i ? -1 : i)
    if (model) press('layer:' + active)
  })
  document.querySelector('.clear').addEventListener('click', () => {
    sound?.play('layer', -3)
    const last = marks[active]
    select(-1)
    if (last) last.focus({ preventScroll: true })
  })
  document.querySelector('.parts').hidden = false
  const param = searchParams.get('layer')
  select(names.indexOf(param), false)

  function interactive() {
    model = ForgeViewer.createAssembly(canvas)
    solo.hidden = active < 0
    canvas.removeAttribute('aria-hidden')
    canvas.tabIndex = 0
    draw()
    scene.classList.add('live')
    canvas.addEventListener('webglcontextlost', () => {
      stopMotion()
      simple()
    })

    const rotate = (amount) => {
      sound?.play('turn', Math.sign(amount))
      animate([state[0] + amount, state[1], state[2], 1, 0], 380)
    }
    const reset = () => {
      sound?.play('layer', -2)
      select(-1)
    }
    document.querySelector('[data-rotate="-1"]').onclick = () => rotate(-Math.PI / 4)
    document.querySelector('[data-rotate="1"]').onclick = () => rotate(Math.PI / 4)
    document.querySelector('[data-home]').onclick = reset
    canvas.addEventListener('keydown', (event) => {
      if (event.altKey || event.metaKey || event.ctrlKey) return
      if (/^[1-7]$/.test(event.key)) {
        const channel = Number(event.key) - 1
        chooseCase(channel, 'case:' + channel)
      } else if (event.key === 'Enter') activate(null, 3)
      else if (event.key === 'Home') reset()
      else if (event.key === 'ArrowLeft') rotate(-0.32)
      else if (event.key === 'ArrowRight') rotate(0.32)
      else if (['ArrowUp', 'ArrowDown'].includes(event.key)) {
        sound?.play('turn', event.key === 'ArrowUp' ? 1 : -1)
        animate([
          state[0],
          clamp(state[1] + (event.key === 'ArrowUp' ? 0.13 : -0.13), 0.24, 1.17),
          state[2],
          1,
          0,
        ])
      } else return
      event.preventDefault()
    })

    sync()
  }
  function simple() {
    model = null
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
  // The lightweight poster remains visible until the first real WebGL frame.
  let ready
  function loadModel() {
    if (!ready)
      ready = new Promise((resolve) => {
        const script = document.createElement('script')
        script.src = '/assembly.min.js?v=5'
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
  if (customSpace) state[2] = fraction * 0.01
  controls.hidden = false
  enlarge.hidden = false
  const stage = scene.querySelector('.stage')
  const hint = document.createElement('span')
  hint.className = 'instrument-hint'
  hint.setAttribute('aria-hidden', 'true')
  hint.hidden = true
  stage.append(hint)
  function hitAt(x, y) {
    const r = canvas.getBoundingClientRect()
    const u = (x - r.left) / r.width, v = (y - r.top) / r.height
    const token = model.controlAt(u, v)
    const picked = token ? (token.startsWith('layer:') ? 3 : 1) : model.pick(u, v)
    return { token, picked }
  }
  function caption(token) {
    if (token === 'dial') return ru ? 'Повернуть · сменить задачу' : 'Turn to change task'
    if (token.startsWith('case:')) return nameOfCase(Number(token.slice(5)))
    const i = Number(token.slice(6))
    if (i === -1) return ru ? 'Общий вид' : 'Overview'
    return notes[i + 1].querySelector('h2').lastChild.textContent
  }
  function showHint(text, x, y) {
    const box = stage.getBoundingClientRect()
    hint.classList.remove('selected-task')
    hint.textContent = text
    hint.hidden = false
    const edge = hint.offsetWidth / 2 + 5
    hint.style.setProperty('--x', clamp(x - box.left, edge, box.width - edge) + 'px')
    hint.style.setProperty('--y', Math.max(5, y - box.top - hint.offsetHeight - 24) + 'px')
  }
  function previewControl(token) {
    if (instrument.hover === token) return
    instrument.hover = token
    canvas.style.cursor = token ? 'pointer' : ''
    if (model) draw()
  }
  let probe, hideHint
  function clearHighlight() {
    cancelAnimationFrame(probe)
    clearTimeout(hideHint)
    hint.hidden = true
    previewControl(null)
    highlight(-1)
  }
  function touchHint(text, x, y) {
    clearTimeout(hideHint)
    showHint(text, x, y)
    hint.classList.add('selected-task')
    hideHint = setTimeout(() => (hint.hidden = true), 1450)
  }
  stage.addEventListener('pointerleave', (e) => {
    if (e.pointerType !== 'touch') clearHighlight()
  })
  for (const [index, mark] of marks.entries()) {
    mark.addEventListener('pointerenter', () => highlight(index))
    mark.addEventListener('pointerleave', clearHighlight)
  }
  for (const area of [scene, controls]) {
    for (const event of ['pointermove', 'pointerdown', 'focusin', 'keydown'])
      area.addEventListener(event, loadModel, { once: true, passive: true })
  }
  stage.addEventListener('pointerdown', (e) => {
    if (!e.isPrimary || e.button !== 0) return
    clearHighlight()
    stopMotion()
    loadModel()
    stage.setPointerCapture(e.pointerId)
    const dial = model && hitAt(e.clientX, e.clientY).token === 'dial'
    drag = { x: e.clientX, y: e.clientY, a: state[0], b: state[1], moved: false,
      dial, channel: instrument.scenario, detent: 0 }
  })
  stage.addEventListener('pointermove', (e) => {
    if (!e.isPrimary) return
    if (!drag) {
      if (model && e.pointerType === 'mouse') {
        cancelAnimationFrame(probe)
        probe = requestAnimationFrame(() => {
          if (!model || drag) return
          const { token, picked } = hitAt(e.clientX, e.clientY)
          const key = token || (picked === 3 ? 'cover' : null)
          if (instrument.hover !== key) {
            if (token) showHint(caption(token), e.clientX, e.clientY)
            else hint.hidden = true
            previewControl(key)
          }
          if (!isolated && state[2] >= 0.96) highlight(picked)
        })
      }
      return
    }
    const x = e.clientX - drag.x,
      y = e.clientY - drag.y
    if (Math.abs(x) + Math.abs(y) < 5 && !drag.moved) return
    if (e.pointerType === 'touch' && !drag.moved && Math.abs(y) > Math.abs(x)) return
    drag.moved = true
    if (drag.dial) {
      const step = Math.round((Math.abs(x) >= Math.abs(y) ? x : -y) / 23)
      if (step !== drag.detent) {
        drag.detent = step
        const n = questions.length
        const i = ((drag.channel + step) % n + n) % n
        chooseCase(i, 'dial')
        if (e.pointerType === 'touch') touchHint(nameOfCase(i), e.clientX, e.clientY)
      }
      return
    }
    // Discrete notches only on intentional rotation. The camera's own
    // animations, scrolling, hover and vertical touch gestures stay silent.
    const notch = Math.floor(Math.hypot(x, y) / Math.max(32, canvas.clientWidth * 0.1))
    if (notch !== drag.notch) {
      drag.notch = notch
      sound?.play('turn', Math.sign(x))
    }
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
      sound?.prepare()
      await loadModel()
      if (!model) return
      const { token, picked } = hitAt(e.clientX, e.clientY)
      activate(token, picked)
      if (e.pointerType === 'touch' && (token || picked >= 0)) {
        const isTask = token === 'dial' || token?.startsWith('case:')
        const text = isTask ? nameOfCase(instrument.scenario) : caption('layer:' + active)
        touchHint(text, e.clientX, e.clientY)
      }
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
    stopMotion()
    select(-1, false)
    customSpace = true
    const next = Number(slider.value) / 100
    if (next !== state[2] && (next === 0 || next === 1)) sound?.play('layer', next ? 2 : -3)
    else if (Math.round(next * 8) !== Math.round(state[2] * 8)) sound?.play('turn', next * 4 - 2)
    state[2] = next
    state[3] = 1
    state[4] = 0
    draw()
    sync()
  })
  document.querySelector('[data-fold]').onclick = () => {
    if (state[2] > 0) sound?.play(motionEnabled && model ? 'close' : 'cover')
    customSpace = true
    select(-1, false)
    animate(closed.slice(), 1140)
  }
  document.querySelector('[data-open]').onclick = () => {
    if (state[2] < 1) sound?.play(motionEnabled && model ? 'open' : 'layer')
    customSpace = false
    select(-1, false)
    animate(initial.slice(), 980)
  }

  // The story is one viewport plus a finite run of native scroll. On phones
  // any overflow above the model scrolls away before the frame pins.
  let scrollFrame = 0
  let pinAt = 0
  let releaseAt = 1
  let previousY = window.scrollY
  let packedScale
  function measure() {
    if (dialog.open) return
    packedScale = Number(getComputedStyle(stage).getPropertyValue('--packed-scale')) || 1
    const viewport = document.documentElement.clientHeight
    let lead = 0
    if (stacked.matches && scene.offsetTop > 0) {
      const overflow = header.offsetHeight + sheet.offsetHeight - viewport
      if (overflow > 0) {
        const offer = sheet.querySelector('.offer')
        const breaks = ['h1', 'p', '.cta'].map((selector) =>
          header.offsetHeight + offer.offsetTop + offer.querySelector(selector).offsetTop - 12)
        lead = breaks.find((y) => y >= overflow) ?? header.offsetHeight + scene.offsetTop
      }
    }
    panel.style.setProperty('--lead', lead + 'px')
    const pin = Math.max(0, panel.offsetHeight - viewport)
    panel.style.setProperty('--pin', -pin + 'px')
    pinAt = story.offsetTop + pin
    releaseAt = Math.max(pinAt + 1, story.offsetTop + story.offsetHeight - viewport)
  }
  // The renderer opens the three physical gaps at different points along this
  // path. Keep the camera on one arc, so reversing scroll retraces it exactly.
  function assemblyPose(open, turn = smoothstep(open)) {
    return [
      closed[0] + (initial[0] - closed[0]) * turn,
      closed[1] + (initial[1] - closed[1]) * turn,
      open,
      packedScale + (1 - packedScale) * smoothstep(open, 0.1, 1),
      0,
    ]
  }
  function pose() {
    const travel = releaseAt - pinAt
    const start = pinAt * 0.55
    const finish = pinAt + travel * 0.84
    return assemblyPose(1 - clamp((window.scrollY - start) / (finish - start), 0, 1))
  }
  // One vertical wheel gesture moves between the two end stops. Leave native
  // scrolling alone outside the pinned frame, including forms in #cases.
  function onWheel(event) {
    if (event.defaultPrevented || !event.cancelable || drag || isolated ||
        event.ctrlKey || event.metaKey || event.altKey || event.shiftKey ||
        Math.abs(event.deltaY) <= Math.abs(event.deltaX)) return

    const open = event.deltaY < 0
    const modal = dialog.open
    if (!modal && (!motionEnabled || window.scrollY < pinAt - 1 || window.scrollY > releaseAt + 1))
      return
    if (wheelTarget?.open === open) {
      event.preventDefault()
      return
    }
    const end = open ? Math.ceil(pinAt) : Math.floor(releaseAt)
    const atEnd = open ? state[2] >= 0.999 : state[2] <= 0.001
    if (!wheelTarget && atEnd && (modal || Math.abs(window.scrollY - end) <= 1)) return

    event.preventDefault()
    clearHighlight()
    select(-1, false)
    customSpace = modal && !open
    // Moving the scroll position inside the pinned span keeps the next
    // gesture native. Only the 3D pose moves during the transition.
    if (!modal) window.scrollTo({ top: end, behavior: 'instant' })
    const target = modal ? (open ? initial : closed).slice() : assemblyPose(Number(open))
    const angle = state[0] - target[0]
    state[0] = target[0] + Math.atan2(Math.sin(angle), Math.cos(angle))
    const ms = 260 + 420 * Math.abs(target[2] - state[2])
    animate(target, ms, { open, y: window.scrollY })
  }
  panel.addEventListener('wheel', onWheel, { passive: false })
  dialog.addEventListener('wheel', onWheel, { passive: false })
  function openCartridge() {
    if (!model || !motionEnabled) {
      state = initial.slice()
      draw()
      return
    }
    // First turn the printed cover into the light, then lift the trays.
    const start = performance.now()
    function tick(now) {
      const t = clamp((now - start) / 1780, 0, 1)
      const open = clamp((t - 0.135) / 0.865, 0, 1)
      state = assemblyPose(open, smoothstep(t, 0, 0.89))
      draw()
      if (t < 1) frame = requestAnimationFrame(tick)
      else sync()
    }
    frame = requestAnimationFrame(tick)
  }
  function followScroll() {
    if (!motionEnabled || dialog.open || drag || scrollFrame || wheelTarget) return
    cancelAnimationFrame(frame)
    customSpace = false
    let last = performance.now()
    function step(now) {
      scrollFrame = 0
      const target = pose()
      const amount = 1 - Math.exp(-clamp(now - last, 4, 80) / 42)
      last = now
      const settled = window.scrollY >= releaseAt ||
        state.every((v, i) => Math.abs(v - target[i]) < 0.001)
      state = settled ? target : state.map((v, i) => v + (target[i] - v) * amount)
      draw()
      if (!settled) scrollFrame = requestAnimationFrame(step)
      else sync()
    }
    scrollFrame = requestAnimationFrame(step)
  }
  function onScroll() {
    const y = window.scrollY
    const away = previousY >= releaseAt && y >= releaseAt
    previousY = y
    if (instrument.hover || !hint.hidden) clearHighlight()
    if (dialog.open || !motionEnabled) return
    if (wheelTarget) {
      if (Math.abs(y - wheelTarget.y) <= 1) return
      // An anchor, keyboard action or touch gesture took over mid-transition.
      stopMotion()
    } else if (away) return
    followScroll()
  }
  function onLayout() {
    measure()
    if (!dialog.open && motionEnabled && !customSpace && active < 0 && window.scrollY > 0)
      followScroll()
    draw()
  }
  function updateMotion() {
    motionEnabled = !reduced.matches || optedIn
    document.documentElement.classList.toggle('allow-motion', motionEnabled)
    motion.parentElement.hidden = !reduced.matches
    motion.checked = motionEnabled
    story.classList.toggle('scrolling', motionEnabled)
    document.dispatchEvent(new CustomEvent('motionchange', { detail: motionEnabled }))
    measure()
  }
  function changeMotion() {
    stopMotion()
    updateMotion()
    if (!dialog.open && !customSpace && active < 0)
      state = motionEnabled ? pose() : initial.slice()
    draw()
    if (motionEnabled) loadModel()
  }
  motion.addEventListener('change', () => {
    optedIn = motion.checked
    try {
      if (optedIn) localStorage.setItem(motionKey, 'on')
      else localStorage.removeItem(motionKey)
    } catch {
      // The setting still works for this page.
    }
    changeMotion()
  })
  reduced.addEventListener('change', changeMotion)
  story.classList.add('enhanced')
  updateMotion()
  const intro = motionEnabled && !customSpace && active < 0 && window.scrollY === 0 &&
    ['', '#start', '#main'].includes(location.hash)
  if (intro) state = assemblyPose(0)
  else if (motionEnabled && !customSpace && active < 0) state = pose()
  const observer = new ResizeObserver(onLayout)
  observer.observe(scene)
  observer.observe(sheet)
  window.addEventListener('resize', onLayout)
  window.addEventListener('scroll', onScroll, { passive: true })
  window.addEventListener('pageshow', () => {
    if (window.scrollY > 0) onLayout()
    sync()
  })
  // The mobile header can cross a line-break threshold when the fonts load.
  // Settle a direct link once, without interrupting input or history restoration.
  const fragment = location.hash
  if (['#cases', '#how', '#updates', '#install'].includes(fragment) &&
      performance.getEntriesByType('navigation')[0]?.type === 'navigate') {
    const cancel = new AbortController()
    for (const event of ['wheel', 'touchstart', 'keydown', 'pointerdown'])
      window.addEventListener(event, () => cancel.abort(), { passive: true, signal: cancel.signal })
    window.addEventListener('load', async () => {
      await document.fonts.ready
      requestAnimationFrame(() => {
        if (!cancel.signal.aborted && location.hash === fragment) {
          measure()
          document.getElementById(fragment.slice(1))?.scrollIntoView({ behavior: 'instant' })
        }
        cancel.abort()
      })
    }, { once: true })
  }
  document.fonts.ready.then(onLayout)
  if (motionEnabled) {
    loadModel().then(() => {
      if (intro && !window.scrollY && !dialog.open && active < 0 && !drag && !scrollFrame && !wheelTarget)
        openCartridge()
    })
  }
  draw()
  still.parentElement.querySelector('source')?.remove()
  sync()
})()
