
/**************************************************************************
 *  hook_auto.py
 *  ▸ 대상 프로세스 : TARGETS에 입력(부분일치, 대소문자 무시)
 *  ▸ 각 PID 에 지정한 JS 주입
 *  ▸ 장치 연결/열람/주입 단계 내결함성 강화
 **************************************************************************/

import sys, time, frida

# 후킹 대상(소문자, 부분일치)
TARGETS = tuple(s.lower() for s in ("medusa", "channel", "speech_inter_client"))
POLL    = 3.0  # seconds
RETRY_S = 2.0  # seconds

def read_js(path):
    with open(path, encoding="utf-8") as f:
        return f.read()

def on_message(pid):
    def _cb(msg, data):
        t = msg.get("type")
        if t == "error":
            stack = msg.get("stack") or msg.get("description") or str(msg)
            print(f"[JS-ERR:{pid}] {stack}")
        elif t == "send":
            pl = msg.get("payload") or {}
            tag   = pl.get("t")    or "send"
            kind  = pl.get("kind") or "-"
            leng  = pl.get("len")  or "-"
            print(f"[JS:{pid}] {tag} {kind} {leng}")
        else:
            print(f"[JS-MSG:{pid}] {msg}")
    return _cb

def attach_session(dev, proc, code):
    print(f"[+] inject ▶ {proc.name} (pid {proc.pid})")
    sess = dev.attach(proc.pid)
    script = sess.create_script(code)  # V8 기본
    script.on("message", on_message(proc.pid))
    script.load()
    return sess

def connect_device(remote):
    while True:
        try:
            return frida.get_device_manager().add_remote_device(remote)
        except frida.TransportError as e:
            print(f"[!] device connect failed: {e}; retry in {RETRY_S}s")
            time.sleep(RETRY_S)

def main(remote, jsfile):
    dev     = connect_device(remote)
    js_code = read_js(jsfile)
    live    = {}  # pid -> Session

    print("[?] live-injector running ? Ctrl-C to quit")
    try:
        while True:
            # 1) 프로세스 스캔
            try:
                procs = dev.enumerate_processes()
            except frida.TransportError as e:
                print(f"[!] enumerate failed: {e}; reconnecting…")
                dev = connect_device(remote)
                time.sleep(RETRY_S)
                continue

            # 2) 대상 판별 및 주입
            for p in procs:
                try:
                    name_l = (p.name or "").lower()
                    if any(t in name_l for t in TARGETS) and p.pid not in live:
                        try:
                            live[p.pid] = attach_session(dev, p, js_code)
                        except Exception as e:
                            print(f"[!] inject failed {p.name}({p.pid}): {e}")
                except Exception as e:
                    print(f"[!] process scan error on {getattr(p,'name','?')}:{getattr(p,'pid','?')} → {e}")

            # 3) 세션 정리
            for pid, s in list(live.items()):
                try:
                    if s.is_detached:
                        print(f"[-] detached {pid}")
                        live.pop(pid, None)
                except Exception:
                    live.pop(pid, None)

            time.sleep(POLL)

    except KeyboardInterrupt:
        print("\n[?] detach all & exit")
        for s in list(live.values()):
            try: s.detach()
            except: pass

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: 0911_hook_auto.py <ip:port> <js-file>")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])
