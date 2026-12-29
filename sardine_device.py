"""Real-GPU device-fingerprint harvester for the Sardine payload.

Launches a real (headless) Chromium via Playwright with ANGLE/D3D11 so WebGL
reports the machine's actual GPU — then extracts every device signal Sardine
scores that a pure-Python session cannot synthesize:

  - WebGL vendor/renderer/params/shader precisions/extensions (p209 + p210)
  - the canvas 2D pixel fingerprint (canvasHash)
  - the WebGL rendered-image hash (webglImageHash)
  - locally-installed font list (font entries)
  - navigator/screen values for worker-agreement probes

The result is cached on disk (sardine_device.json next to this file, or
/data on the VPS) and refreshed every DEVICE_TTL (default 24h — GPU and
fonts are stable; a cache hit costs zero browser launches). Callers that
need a *specific* GPU string (e.g. to match a proxy country or a chosen
identity) pass `vendor_filter`/`renderer_contains`.

Playwright is optional: harvest_device_profile() returns None on any
failure and the payload falls back to the static per-identity values.
"""

import json
import os
import tempfile
import time

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

# ponytail: same _DATA_DIR logic as credits.py — /data on the VPS, else next
# to the source.
_DATA_DIR = '/data' if os.path.isdir('/data') else os.path.dirname(
    os.path.abspath(__file__))
_DEVICE_FILE = os.path.join(_DATA_DIR, 'sardine_device.json')
_DEVICE_TTL = 24 * 3600  # GPU + fonts are stable; refresh daily

_HARVEST_JS = """
() => {
    const out = {};
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl', {alpha:true, antialias:true, depth:true,
        failIfMajorPerformanceCaveat:false, powerPreference:'default',
        premultipliedAlpha:true, preserveDrawingBuffer:false, stencil:false});
    if (gl) {
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        const dbg = (fn) => { try { return String(gl.getParameter(fn)); } catch(e){ return ''; } };
        out.webgl = {
            version: dbg(gl.VERSION),
            vendor: dbg(gl.VENDOR),
            vendorUnmasked: ext ? dbg(ext.UNMASKED_VENDOR_WEBGL) : '',
            renderer: dbg(gl.RENDERER),
            rendererUnmasked: ext ? dbg(ext.UNMASKED_RENDERER_WEBGL) : '',
            shadingLanguageVersion: dbg(gl.SHADING_LANGUAGE_VERSION),
            contextAttributes: gl.getContextAttributes() || {},
            parameters: {},
            extensions: gl.getSupportedExtensions() || [],
            shaderPrecisions: {},
        };
        const P = {ALPHA_BITS: gl.ALPHA_BITS, BLUE_BITS: gl.BLUE_BITS,
            GREEN_BITS: gl.GREEN_BITS, RED_BITS: gl.RED_BITS,
            DEPTH_BITS: gl.DEPTH_BITS, STENCIL_BITS: gl.STENCIL_BITS,
            MAX_TEXTURE_SIZE: gl.MAX_TEXTURE_SIZE,
            MAX_RENDERBUFFER_SIZE: gl.MAX_RENDERBUFFER_SIZE,
            MAX_VERTEX_ATTRIBS: gl.MAX_VERTEX_ATTRIBS,
            MAX_VERTEX_UNIFORM_VECTORS: gl.MAX_VERTEX_UNIFORM_VECTORS,
            MAX_VARYING_VECTORS: gl.MAX_VARYING_VECTORS,
            MAX_FRAGMENT_UNIFORM_VECTORS: gl.MAX_FRAGMENT_UNIFORM_VECTORS,
            MAX_TEXTURE_IMAGE_UNITS: gl.MAX_TEXTURE_IMAGE_UNITS,
            MAX_COMBINED_TEXTURE_IMAGE_UNITS: gl.MAX_COMBINED_TEXTURE_IMAGE_UNITS,
            ALIASED_LINE_WIDTH_RANGE: gl.ALIASED_LINE_WIDTH_RANGE,
            ALIASED_POINT_SIZE_RANGE: gl.ALIASED_POINT_SIZE_RANGE,
            MAX_VERTEX_TEXTURE_IMAGE_UNITS: gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS};
        for (const [k, fn] of Object.entries(P)) {
            try { const v = gl.getParameter(fn);
                  out.webgl.parameters[k] = Array.isArray(v) ? Array.from(v) : v; } catch(e){}
        }
        try {
            const aniso = gl.getExtension('EXT_texture_filter_anisotropic');
            if (aniso) out.webgl.anisotropy = String(gl.getParameter(aniso.MAX_TEXTURE_MAX_ANISOTROPY_EXT));
        } catch(e){}
        for (const nm of ['VERTEX', 'FRAGMENT']) {
            try {
                const sh = gl.createShader(nm === 'VERTEX' ? gl.VERTEX_SHADER : gl.FRAGMENT_SHADER);
                gl.shaderSource(sh, 'void main(){}');
                gl.compileShader(sh);
                const hf = gl.getShaderPrecisionFormat(nm === 'VERTEX' ? gl.VERTEX_SHADER : gl.FRAGMENT_SHADER, gl.HIGH_FLOAT);
                out.webgl.shaderPrecisions[nm + '_HIGH_FLOAT'] = hf ? [hf.rangeMin, hf.rangeMax, hf.precision] : null;
            } catch(e){}
        }
    }
    // canvas 2D pixel fingerprint (the fpjs probe the collector re-hashes)
    try {
        const c2 = document.createElement('canvas');
        c2.width = 2000; c2.height = 200;
        const ctx = c2.getContext('2d');
        ctx.rect(0,0,10,10); ctx.rect(2,2,6,6);
        out.canvasWinding = (!ctx.isPointInPath(5,5,'evenodd')) ? 'yes' : 'no';
        ctx.textBaseline = 'alphabetic';
        ctx.fillStyle = '#f60'; ctx.fillRect(125,1,62,20);
        ctx.fillStyle = '#069'; ctx.font = '11pt no-real-font-123';
        ctx.fillText('Cwm fjordbank glyphs vext quiz, \\u{1F603}', 2, 15);
        ctx.fillStyle = 'rgba(102, 204, 0, 0.2)';
        ctx.font = '18pt Arial';
        ctx.fillText('Cwm fjordbank glyphs vext quiz, \\u{1F603}', 4, 45);
        ctx.globalCompositeOperation = 'multiply';
        ctx.fillStyle = 'rgb(255,0,255)';
        ctx.beginPath(); ctx.arc(50,50,50,0,Math.PI*2,true); ctx.closePath(); ctx.fill();
        ctx.fillStyle = 'rgb(0,255,255)';
        ctx.beginPath(); ctx.arc(100,50,50,0,Math.PI*2,true); ctx.closePath(); ctx.fill();
        ctx.fillStyle = 'rgb(255,255,0)';
        ctx.beginPath(); ctx.arc(75,100,50,0,Math.PI*2,true); ctx.closePath(); ctx.fill();
        ctx.fillStyle = 'rgb(255,0,255)';
        ctx.arc(75,75,75,0,Math.PI*2,true); ctx.arc(75,75,25,0,Math.PI*2,true);
        ctx.fill('evenodd');
        out.canvasDataURL = c2.toDataURL();
    } catch(e) { out.canvasDataURL = ''; }
    // WebGL rendered-image hash input (fpjs webgl probe)
    try {
        const c3 = document.createElement('canvas');
        c3.width = 256; c3.height = 256;
        const g3 = c3.getContext('webgl');
        g3.viewport(0, 0, 256, 256);
        const vs = 'attribute vec2 p;varying vec2 uv;void main(){uv=p;gl_Position=vec4(p,0.,1.);}';
        const fs = 'precision highp float;varying vec2 uv;void main(){gl_FragColor=vec4(uv,0.5+0.5*sin(uv.x*10.),1.);}';
        function mk(t, src){const s=g3.createShader(t);g3.shaderSource(s,src);g3.compileShader(s);return s;}
        const pr = g3.createProgram();
        g3.attachShader(pr, mk(g3.VERTEX_SHADER, vs));
        g3.attachShader(pr, mk(g3.FRAGMENT_SHADER, fs));
        g3.linkProgram(pr); g3.useProgram(pr);
        const buf = g3.createBuffer();
        g3.bindBuffer(g3.ARRAY_BUFFER, buf);
        g3.bufferData(g3.ARRAY_BUFFER, new Float32Array([-1,-1,1,-1,1,1,-1,1]), g3.STATIC_DRAW);
        const loc = g3.getAttribLocation(pr, 'p');
        g3.enableVertexAttribArray(loc);
        g3.vertexAttribPointer(loc, 2, g3.FLOAT, false, 0, 0);
        g3.drawArrays(g3.TRIANGLE_FAN, 0, 4);
        out.webglImage = c3.toDataURL();
    } catch(e) { out.webglImage = ''; }
    // locally-detected fonts (offsetWidth probe — same as the collector)
    try {
        const fonts = ['Arial','Arial Black','Arial Narrow','Calibri','Cambria','Candara',
            'Comic Sans MS','Consolas','Courier','Courier New','Georgia','Impact','Lucida Console',
            'Microsoft Sans Serif','Palatino Linotype','Segoe UI','Tahoma','Times New Roman',
            'Trebuchet MS','Verdana','Segoe UI Light','Segoe UI Semibold','Segoe UI Emoji',
            'Lucida Sans Unicode','Franklin Gothic Medium','Garamond','Century Gothic'];
        const test = 'mmmmmmmmmmlli';
        const s = document.createElement('span');
        s.style.cssText = 'position:absolute;left:-9999px;font-size:72px;white-space:nowrap;';
        s.textContent = test;
        document.body.appendChild(s);
        const wBase = {};
        for (const f of ['monospace', 'serif', 'sans-serif']) {
            s.style.fontFamily = f;
            wBase[f] = s.offsetWidth;
        }
        const detected = [];
        for (const f of fonts) {
            let found = false;
            for (const b of Object.keys(wBase)) {
                s.style.fontFamily = '"' + f + '",' + b;
                if (s.offsetWidth !== wBase[b]) { found = true; break; }
            }
            if (found) detected.push(f);
        }
        s.remove();
        out.fonts = detected;
    } catch(e) { out.fonts = []; }
    out.platform = navigator.platform;
    out.hardwareConcurrency = navigator.hardwareConcurrency;
    out.deviceMemory = navigator.deviceMemory;
    out.languages = navigator.languages;
    out.screen = {w: screen.width, h: screen.height, aw: screen.availWidth,
                  ah: screen.availHeight, dpr: window.devicePixelRatio, cd: screen.colorDepth};
    out.ua = navigator.userAgent;
    out.chromeMajor = (navigator.userAgent.match(/Chrome\\/(\\d+)/) || [])[1] || '';
    return out;
}
"""


def _load_cache():
    try:
        with open(_DEVICE_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if data.get('harvested_at', 0) + _DEVICE_TTL > time.time():
            return data
    except Exception:
        pass
    return None


def _save_cache(profile):
    try:
        os.makedirs(_DATA_DIR, exist_ok=True)
        tmp = tempfile.NamedTemporaryFile(
            'w', dir=_DATA_DIR, delete=False, suffix='.tmp',
            encoding='utf-8')
        json.dump(profile, tmp)
        tmp.close()
        os.replace(tmp.name, _DEVICE_FILE)
    except Exception:
        pass


def harvest_device_profile(force=False, screen=None, timeout_ms=20000):
    """Harvest the real GPU/canvas/font fingerprint. Returns the profile dict
    or None. `screen` = {'width','height'} to make the cached screen values
    match an identity we plan to reuse (the harvest only stores; identity
    generation still samples from its own pools)."""
    if not force:
        cached = _load_cache()
        if cached:
            return cached
    if sync_playwright is None:
        return None
    try:
        args = ['--use-gl=angle', '--use-angle=d3d11',
                '--disable-blink-features=AutomationControlled']
        with sync_playwright() as p:
            b = p.chromium.launch(headless=True, args=args)
            vp = {'width': (screen or {}).get('width', 1920),
                  'height': (screen or {}).get('height', 1080)}
            pg = b.new_page(viewport=vp)
            pg.goto('about:blank', timeout=timeout_ms)
            data = pg.evaluate(_HARVEST_JS)
            b.close()
        if not data or not data.get('webgl'):
            return None
        data['harvested_at'] = time.time()
        _save_cache(data)
        return data
    except Exception:
        return None


def get_device_profile(screen=None):
    """Cache-first accessor used by whop.generate_identity /
    _sardine_build_payload. Never raises, never blocks longer than one
    browser launch (first call per day)."""
    return harvest_device_profile(force=False, screen=screen)


if __name__ == '__main__':
    import sys
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass
    prof = harvest_device_profile(force=True)
    if prof:
        print('GPU:', prof['webgl']['rendererUnmasked'])
        print('fonts:', len(prof['fonts']))
        print('canvas dataURL:', len(prof['canvasDataURL']), 'bytes')
        print('webglImage:', len(prof['webglImage']), 'bytes')
        print('saved:', _DEVICE_FILE)
    else:
        print('harvest failed (playwright missing or browser error)')
