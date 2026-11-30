// Go Fly Wx proxy: fetches aviation data that browsers can't get directly.
const ALLOW = /^https:\/\/(aviationweather\.gov\/api\/data\/|plan\.navcanada\.ca\/weather\/api\/|notams\.aim\.faa\.gov\/notamSearch\/search$|api\.adsb\.lol\/v2\/|opensky-network\.org\/api\/states\/all\?|services\.swpc\.noaa\.gov\/products\/(noaa-scales|noaa-planetary-k-index-forecast)\.json$)/;
const POST_OK = /^https:\/\/notams\.aim\.faa\.gov\/notamSearch\/search$/;

export default {
  async fetch(req) {
    const cors = { 'Access-Control-Allow-Origin': '*' };
    const url = new URL(req.url);
    if (url.pathname === '/robots.txt') return new Response('User-agent: *\nAllow: /\n', { headers: { 'Content-Type': 'text/plain' } });
    if (req.method === 'OPTIONS')
      return new Response(null, { headers: { ...cors, 'Access-Control-Allow-Headers': '*' } });
    // check the URL as fetch() will see it (resolves ../ and %2e%2e) so the allowlist can't be walked out of
    let u = url.searchParams.get('url') || '';
    try { const t = new URL(u); u = (t.username || t.password) ? '' : t.href; } catch (e) { u = ''; }
    if (!ALLOW.test(u)) return new Response('Go Fly Wx proxy: only aviation weather and traffic requests are allowed.', { status: 403, headers: cors });
    const post = url.searchParams.get('post');
    let r;
    if (post != null) {
      if (!POST_OK.test(u)) return new Response('POST not allowed for this source', { status: 403, headers: cors });
      r = await fetch(u, { method: 'POST', body: post,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'GoFlyWx/1.0' } });
    } else {
      r = await fetch(u, { headers: { 'User-Agent': 'GoFlyWx/1.0' }, cf: { cacheTtl: /adsb|opensky/.test(u) ? 5 : 60, cacheEverything: true } });
    }
    return new Response(r.body, {
      status: r.status,
      // relayed as data only: never rendered or run as a page on the proxy's origin
      headers: { ...cors, 'Content-Type': r.headers.get('Content-Type') || 'application/json', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox" }
    });
  }
};
