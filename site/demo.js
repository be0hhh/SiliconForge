// The static page contains every example. No probes, requests or user data.
;(() => {
  const scenarios = [...document.querySelectorAll('[data-scenario]')]
  const links = [...document.querySelectorAll('[data-demo]')]
  const language = document.querySelector('a.language')
  const choices = new Map()

  function show(section, choice = choices.get(section) || 0, updateUrl = true) {
    choices.set(section, choice)
    for (const panel of scenarios) panel.hidden = panel !== section
    for (const link of links) {
      if (link.dataset.demo === section.id) link.setAttribute('aria-current', 'true')
      else link.removeAttribute('aria-current')
    }
    const buttons = section.querySelectorAll('[data-choice]')
    const results = section.querySelectorAll('[data-result]')
    const expanded = section.querySelector('[data-result]:not([hidden]) details').open
    buttons.forEach((button, index) => {
      button.setAttribute('aria-pressed', String(index === choice))
      results[index].hidden = index !== choice
    })
    results[choice].querySelector('details').open = expanded
    const hash = '#' + (choice ? results[choice].id : section.id)
    language.hash = hash
    if (updateUrl && location.hash !== hash) history.replaceState(null, '', hash)
  }

  function readLocation() {
    const id = location.hash.slice(1)
    const section = scenarios.find(panel => [panel.id, panel.id + '-1', panel.id + '-2'].includes(id))
    if (!section && id) return
    show(section || scenarios[0], id.endsWith('-2') ? 1 : 0, false)
  }

  document.querySelector('.demo').classList.add('interactive')
  for (const section of scenarios) {
    const group = section.querySelector('[role="group"]')
    group.hidden = false
    group.addEventListener('click', event => {
      const button = event.target.closest('[data-choice]')
      if (button) show(section, Number(button.dataset.choice))
    })
  }
  for (const link of links) {
    link.addEventListener('click', event => {
      if (event.button || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return
      event.preventDefault()
      show(document.getElementById(link.dataset.demo))
    })
  }
  show(scenarios[0], 0, false)
  readLocation()
  for (const section of scenarios) {
    section.querySelector('.outcomes').setAttribute('aria-live', 'polite')
  }
  window.addEventListener('hashchange', readLocation)
})()
