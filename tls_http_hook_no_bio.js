
/**************************************************************************
 *  tls_http_hook_no_bio.js
 *  ▸ TLS 평문 (SSL_* / mbedtls_ssl_*) ─ BIO 암호문 제외
 *  ▸ HTTP/2 (nghttp2_session_mem_send / nghttp2_session_mem_recv)
 *  ▸ 덤프: /tmp/mj/<PID>__{tls_plain|h2_frame}.bin
 **************************************************************************/

(function () {

  /* ───── 0) 공통: 파일 핸들/유틸 ───── */
  const pid     = Process.id;
  const baseDir = "/tmp/mj";
  const prefix  = `${baseDir}/${pid}__`;

  function mkdir_p(path) {
    try {
      const mkptr = (typeof Module.findExportByName === "function")
        ? Module.findExportByName(null, "mkdir") : null;
      if (!mkptr || typeof NativeFunction !== "function") return;
      const _mkdir = new NativeFunction(mkptr, "int", ["pointer", "int"]);
      let cur = "";
      path.split("/").filter(Boolean).forEach(seg => {
        cur += "/" + seg;
        try { _mkdir(Memory.allocUtf8String(cur), 0o777); } catch (_) {}
      });
    } catch (_) {}
  }
  mkdir_p(baseDir);

  function open(tag) {
    try { return new File(`${prefix}${tag}.bin`, "ab"); } catch { return null; }
  }

  const OUT = {
    tls: open("tls_plain"),
    h2:  open("h2_frame"),
  };

  function dump(kind, ptr, len) {
    try {
      if (!ptr || len <= 0) return;
      const f = OUT[kind];
      if (f) { f.write(ptr.readByteArray(len)); f.flush(); }
    } catch (_) {}
  }

  function readSizeT(ptrToSizeT) {
    try {
      return (Process.pointerSize === 8)
        ? ptrToSizeT.readU64().toNumber()
        : ptrToSizeT.readU32();
    } catch (_) {
      return 0;
    }
  }

  /* ───── 1) TLS 평문 후킹 ───── */
  const TLS_RX = /^(SSL|mbedtls_ssl)_(read(_ex|_early_data)?|write(_ex|_early_data)?)$/i;
  const done = new Set();
  const scanned = new Set();

  function hook(addr, sym) {
    if (!addr) return;
    const key = addr.toString();
    if (done.has(key)) return;

    if (TLS_RX.test(sym)) {
      const isW = /write/i.test(sym);
      Interceptor.attach(addr, {
        onEnter(a){
          this.buf = a[1];
          this.len = (isW ? a[2] : a[1]).toInt32();
        },
        onLeave(r){
          try {
            const n = isW ? this.len : r.toInt32();
            if (n > 0) dump("tls", this.buf, n);
          } catch (_) {}
        }
      });
    }

    done.add(key);
  }

  function scan(mod) {
    if (!mod || scanned.has(mod.name)) return;
    scanned.add(mod.name);
    try {
      mod.enumerateExports().forEach(e => {
        if (TLS_RX.test(e.name)) hook(e.address, e.name);
      });
    } catch (_) {}
  }

  try {
    Process.enumerateModules().forEach(scan);
  } catch (_) {}
  setInterval(() => {
    try {
      Process.enumerateModules().forEach(m => {
        if (!scanned.has(m.name) && /(ssl|mbedtls)/i.test(m.name)) scan(m);
      });
    } catch (_) {}
  }, 1000);

  /* ───── 2) HTTP/2 후킹 (이름 충돌 방지: hookH2 사용) ───── */
  function hookH2(sym, cb) {
    try {
      const addr = Module.findExportByName(null, sym);
      if (addr) Interceptor.attach(addr, cb);
    } catch (_) {}
  }

  // send: nghttp2 가 메모리에 프레임을 구성해 넘길 때
  hookH2("nghttp2_session_mem_send", {
    onEnter(a){ this.pp = a[1]; this.lp = a[2]; }, // *out, *outlen
    onLeave(){
      try {
        const n = readSizeT(this.lp);
        if (n > 0) {
          const buf = this.pp.readPointer();
          dump("h2", buf, n);
        }
      } catch (_) {}
    }
  });

  // recv: 메모리에서 세션으로 프레임을 입력 받을 때
  hookH2("nghttp2_session_mem_recv", {
    onEnter(a){ this.b = a[1]; this.n = a[2].toInt32(); },
    onLeave(){ try { if (this.n > 0) dump("h2", this.b, this.n); } catch (_) {} }
  });

  // 준비 로그/신호
  console.log(`[+] hook ready – dumps @ ${prefix}{tls_plain|h2_frame}.bin`);
  try { send({ t: "ready", pid }); } catch (_) {}

})();
