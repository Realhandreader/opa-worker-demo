// No default cloud destination. Use a dedicated deployment you control.
export function routerOrigin(value=process.env.ROUTER_URL) {
  if (!value) throw Error('Set ROUTER_URL to the HTTPS origin of your own Worker')
  const url=new URL(value)
  if (url.protocol!=='https:' || url.username || url.password || url.pathname!=='/' || url.search || url.hash)
    throw Error('Expected HTTPS origin only')
  return url.origin
}
