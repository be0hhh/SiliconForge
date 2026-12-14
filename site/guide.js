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
  if (!navigator.clipboard?.writeText) return
  for (const aside of document.querySelectorAll('aside')) {
    const button = aside.querySelector('button')
    const message = aside.querySelector('[role="status"]')
    const text = aside.querySelector('blockquote')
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
  }
})()
