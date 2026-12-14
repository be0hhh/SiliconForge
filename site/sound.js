// Short, local one-shots. The sound engine is idle until a model interaction.
window.ForgeSound = (() => {
  const button = document.querySelector('.sound-toggle')
  const Context = window.AudioContext || window.webkitAudioContext
  if (!Context || !button) return null

  const preference = 'siliconforge.sound'
  const ru = document.documentElement.lang === 'ru'
  let enabled = true
  try {
    enabled = localStorage.getItem(preference) !== 'off'
  } catch {
    // The switch also works without persistent storage.
  }

  // Each impact has a start time in ms, body resonance in Hz, decay in ms and weight.
  const voices = {
    key:    [[0, 730, 10, 0.65], [8, 291, 19, 1], [47, 1120, 8, 0.26]],
    layer:  [[0, 480, 16, 0.95], [25, 960, 14, 0.48]],
    dial:   [[0, 1370, 7, 0.55], [5, 668, 9, 0.48]],
    turn:   [[0, 325, 10, 0.32], [13, 595, 6, 0.12]],
    cover:  [[0, 490, 11, 0.65], [16, 140, 46, 1.2], [68, 316, 19, 0.48]],
    open:   [[0, 246, 25, 0.75], [33, 575, 12, 0.49], [127, 395, 19, 0.53], [242, 695, 18, 0.41]],
    close:  [[0, 670, 12, 0.47], [149, 441, 16, 0.61], [302, 305, 22, 0.8], [415, 157, 39, 1.1], [433, 530, 9, 0.42]],
  }
  const buffers = new Map()
  let context
  let playing
  let lastTick = -Infinity
  let serial = 0

  function build(name) {
    const hits = voices[name]
    const rate = context.sampleRate
    const length = Math.max(...hits.map(([at, , decay]) => at + decay * 7))
    const buffer = context.createBuffer(1, Math.ceil(rate * length / 1000), rate)
    const data = buffer.getChannelData(0)
    // A short band-limited contact transient followed by the shell's damped modes.
    for (const [at, frequency, decay, weight] of hits) {
      const start = Math.round(rate * at / 1000)
      const end = Math.min(data.length, start + Math.ceil(rate * decay * 0.007))
      let low = 0, high = 0
      const fast = 1 - Math.exp(-2 * Math.PI * 5600 / rate)
      const slow = 1 - Math.exp(-2 * Math.PI * 1050 / rate)
      for (let i = start; i < end; i++) {
        const t = (i - start) / rate
        const noise = Math.random() * 2 - 1
        low += slow * (noise - low)
        high += fast * (noise - high)
        const tail = Math.exp(-1000 * t / decay)
        const phase = 2 * Math.PI * frequency * t + 0.33 * (1 - Math.exp(-290 * t))
        const grain = high - low
        const contact = grain * (2.05 * Math.exp(-655 * t) + 0.74 * Math.exp(-170 * t))
        const body = (Math.sin(phase) * 0.64 + Math.sin(phase * 2.41) * 0.29 * tail +
          Math.sin(phase * 4.27) * 0.21 * tail * tail) * (0.83 * tail + 0.13 + 0.94 * low)
        const attack = 1 - Math.exp(-4400 * t)
        data[i] += 0.129 * weight * attack * (body * tail + contact)
      }
    }
    buffers.set(name, buffer)
    return buffer
  }

  function silence() {
    serial++
    if (!playing) return
    const { source, gain } = playing
    const now = context.currentTime
    gain.gain.setTargetAtTime(0, now, 0.003)
    source.stop(now + 0.015)
    playing = null
  }

  function prepare() {
    if (!enabled || document.hidden) return
    try {
      if (!context || context.state === 'closed') context = new Context({ latencyHint: 'interactive' })
      if (context.state !== 'running') return context.resume().catch(() => {})
    } catch {
      button.hidden = true
      enabled = false
    }
  }

  function play(name, variation = 0) {
    if (!enabled || document.hidden) return
    const now = performance.now()
    if (name === 'turn' || name === 'dial') {
      if (now - lastTick < (name === 'turn' ? 86 : 42)) return
      lastTick = now
    }
    const resumed = prepare()
    if (!enabled) return
    const id = ++serial
    const fire = () => {
      if (id !== serial || context.state !== 'running' || performance.now() - now > 220) return
      silence()
      const source = context.createBufferSource()
      const gain = context.createGain()
      source.buffer = buffers.get(name) || build(name)
      source.playbackRate.value = 2 ** (variation / 12)
      source.connect(gain).connect(context.destination)
      source.onended = () => {
        source.disconnect()
        gain.disconnect()
        if (playing?.source === source) playing = null
      }
      playing = { source, gain }
      source.start()
    }
    if (context.state === 'running') fire()
    else resumed?.then(fire)
  }

  function update() {
    button.setAttribute('aria-pressed', String(enabled))
    button.title = enabled
      ? (ru ? 'Отключить звуки модели' : 'Mute model sounds')
      : (ru ? 'Включить звуки модели' : 'Enable model sounds')
  }
  button.hidden = false
  update()
  button.addEventListener('click', () => {
    enabled = !enabled
    update()
    try {
      localStorage.setItem(preference, enabled ? 'on' : 'off')
    } catch {
      // Keep the choice for this page.
    }
    if (enabled) play('layer')
    else silence()
  })
  function sleep() {
    silence()
    if (context?.state === 'running') context.suspend().catch(() => {})
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) sleep()
  })
  window.addEventListener('pagehide', sleep)
  return { prepare, play }
})()
