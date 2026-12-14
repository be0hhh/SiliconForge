// Keep a reader's chosen locale when returning to the interactive homepage.
// The guide URLs themselves work without JavaScript or locale redirects.
;(() => {
  const lang = document.documentElement.lang
  for (const a of document.links) {
    if (a.origin === location.origin && (a.pathname === '/' || a.pathname === '/ru/')) {
      const dest = new URL(a.href)
      dest.searchParams.set('lang', lang)
      a.href = dest.href
    }
  }
  const button = document.querySelector('aside button')
  if (!button || !navigator.clipboard?.writeText) return
  const message = document.querySelector('aside [role="status"]')
  const text = document.querySelector('aside blockquote')
  const ru = lang === 'ru'
  let timer
  button.hidden = false
  button.addEventListener('click', async () => {
    clearTimeout(timer)
    try {
      await navigator.clipboard.writeText(text.textContent.trim())
      message.textContent = ru ? 'Запрос скопирован' : 'Request copied'
    } catch {
      const range = document.createRange()
      range.selectNodeContents(text)
      const selection = window.getSelection()
      selection.removeAllRanges()
      selection.addRange(range)
      message.textContent = ru ? 'Скопируйте выделенный текст' : 'Copy the selected text'
    }
    timer = setTimeout(() => (message.textContent = ''), 4000)
  })
})()
