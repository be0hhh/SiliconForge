// Resolve the entry language before the page paints. A direct /ru/ link is explicit.
;(() => {
  const url = new URL(location.href)
  const key = 'siliconforge.language'
  const choice = url.searchParams.get('lang')
  const manual = choice === 'ru' || choice === 'en'
  let saved
  try {
    if (manual) localStorage.setItem(key, choice)
    saved = localStorage.getItem(key)
  } catch {
    // Keep the explicit language in the URL when storage is unavailable.
  }

  const languages = navigator.languages?.length ? navigator.languages : [navigator.language]
  const preferred = languages.map((tag) => tag.toLowerCase().split('-')[0]).find((id) => id === 'ru' || id === 'en')
  const lang = manual ? choice : saved || preferred
  if (manual && saved === choice) url.searchParams.delete('lang')
  if ((manual || url.pathname === '/') && (lang === 'ru' || lang === 'en')) {
    url.pathname = lang === 'ru' ? '/ru/' : '/'
    if (url.pathname !== location.pathname) location.replace(url)
    else if (url.href !== location.href) history.replaceState(history.state, '', url)
  }
})()
