;(() => {
  const ru = document.documentElement.lang === 'ru'
  const questions = [...document.querySelectorAll('[data-case]')]
  const examples = [...document.querySelectorAll('.examples article')]
  const choice = new URLSearchParams(location.search).get('case') || 'all'
  let motion = false
  function show(i) {
    const from = questions.findIndex((q) => q.getAttribute('aria-pressed') === 'true')
    questions.forEach((q, n) => {
      q.setAttribute('aria-pressed', String(i === n))
      examples[n].hidden = n !== i
    })
    if (motion && i !== from && examples[i].getBoundingClientRect().top < innerHeight) {
      const title = examples[i].querySelector('h3')
      title.getAnimations().forEach((anim) => anim.cancel())
      title.animate([{ transform: 'translateY(' + (i > from ? 5 : -5) + 'px)', opacity: 0.65 },
        { transform: 'translateY(0)', opacity: 1 }], { duration: 210, easing: 'ease-out' })
    }
    document.dispatchEvent(new Event('casechange'))
  }
  questions.forEach((q, i) => {
    q.addEventListener('click', () => show(i))
    q.addEventListener('keydown', (e) => {
      const move = {
        ArrowUp: i - 1,
        ArrowLeft: i - 1,
        ArrowDown: i + 1,
        ArrowRight: i + 1,
        Home: 0,
        End: questions.length - 1,
      }
      if (!(e.key in move)) return
      e.preventDefault()
      const n = (move[e.key] + questions.length) % questions.length
      show(n)
      questions[n].focus()
    })
  })
  show(
    Math.max(
      0,
      questions.findIndex((q) => q.dataset.case === choice),
    ),
  )
  document.querySelector('.problems').hidden = false
  const picker = document.querySelector('.problems')
  const select = document.createElement('select')
  select.setAttribute('aria-label', ru ? 'Выберите задачу' : 'Select a goal')
  select.className = 'mobile-case'
  questions.forEach((q, i) =>
    select.add(new Option(q.textContent.trim(), i, false, q.getAttribute('aria-pressed') === 'true')),
  )
  picker.before(select)
  select.addEventListener('change', () => show(Number(select.value)))
  document.addEventListener(
    'casechange',
    () => (select.selectedIndex = questions.findIndex((q) => q.getAttribute('aria-pressed') === 'true')),
  )

  // Only the marks and illustrations move. Each accent runs once as it enters
  // the reading area, without intercepting scroll or delaying the actual text.
  const accents = document.querySelectorAll('.examples, .steps li, .revision, .command')
  const observer = 'IntersectionObserver' in window && new IntersectionObserver((entries) => {
    for (const { target, isIntersecting } of entries) {
      if (!motion || !isIntersecting) continue
      target.classList.add('arrived')
      observer.unobserve(target)
    }
  }, { rootMargin: '0px 0px -64px' })
  document.addEventListener('motionchange', (event) => {
    motion = event.detail
    if (!observer) return
    if (motion) accents.forEach((accent) => observer.observe(accent))
    else {
      observer.disconnect()
      accents.forEach((accent) => accent.classList.remove('arrived'))
    }
  })

  for (const control of document.querySelectorAll('[data-copy],[data-prompt]')) {
    const install = control.hasAttribute('data-copy')
    const root = control.closest(install ? 'section' : 'article')
    const field = root.querySelector(install ? 'code' : 'textarea')
    const status = root.querySelector('.feedback')
    let clear
    control.hidden = false
    if (!install) {
      const restore = root.querySelector('.reset-text')
      function update() {
        restore.hidden = field.value === field.defaultValue
        control.disabled = !field.value.trim()
        status.textContent = ''
      }
      field.addEventListener('input', update)
      restore.addEventListener('click', () => {
        field.value = field.defaultValue
        update()
        field.focus()
      })
    }
    control.addEventListener('click', async () => {
      clearTimeout(clear)
      try {
        await navigator.clipboard.writeText(install ? field.textContent : field.value)
        status.textContent = install
          ? ru
            ? 'Команда скопирована'
            : 'Command copied'
          : ru
            ? 'Запрос скопирован'
            : 'Request copied'
      } catch {
        if (!install) {
          field.focus()
          field.select()
        } else {
          const range = new Range()
          range.selectNodeContents(field)
          getSelection().removeAllRanges()
          getSelection().addRange(range)
        }
        status.textContent = ru ? 'Скопируйте выделенный текст вручную.' : 'Copy the selected text manually.'
      }
      clear = setTimeout(() => (status.textContent = ''), 5500)
    })
  }
})()
