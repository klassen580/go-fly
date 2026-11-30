/* GET /flica-grab: the FLICA "Send to Go Fly" bookmark code, for the short bookmark.
   The short bookmark import()s this as a module on the FLICA page the pilot is logged into.
   This serves flicaGrab() straight out of index.html (between the flicagrab markers), so the two can't drift apart.
   Public in Access (app "Go Fly public files"): it is code only, the same code anyone signed in can read in index.html, and it carries no data. */
export async function onRequestGet({ request, env }) {
  const origin = new URL(request.url).origin;
  let html = '';
  try {
    const r = await env.ASSETS.fetch(new Request(new URL('/', request.url)));
    html = await r.text();
  } catch (e) {}
  const m = html.match(/\/\*<flicagrab>\*\/([\s\S]*?)\/\*<\/flicagrab>\*\//);
  const ver = (html.match(/const APP_VER='([^']+)'/) || [])[1] || '';
  const body = m
    ? `(${m[1].trim()})(${JSON.stringify(origin)},${JSON.stringify(ver)});`
    : `alert(${JSON.stringify('Go Fly: the FLICA bookmark code is not available right now.')});`;
  return new Response(body, {
    status: m ? 200 : 503,
    headers: {
      'Content-Type': 'text/javascript; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Cross-Origin-Resource-Policy': 'cross-origin',
      'Access-Control-Allow-Origin': '*', // a module import from the FLICA page is a CORS request; public code, no cookies needed
    },
  });
}
