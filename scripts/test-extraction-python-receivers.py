"""Inert native AST controls; no fixture source is executed."""
import hashlib, json, pathlib, runpy, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
WORKER=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/"src/lib/recovery-python.py"
extract=runpy.run_path(str(WORKER))["extract"]

CTX="from mitmproxy.net import tls as t\n"
SERVER="t.create_proxy_server_context(method=m,min_version=lo,max_version=hi,cipher_list=cs,ecdh_curve=ec,verify=v,ca_path=p,ca_pemfile=pem,client_cert=cert,legacy_server_connect=flag)"
CLIENT="t.create_client_proxy_context(method=m,min_version=lo,max_version=hi,cipher_list=cs,ecdh_curve=ec,chain_file=chain,alpn_select_callback=cb,request_client_cert=verify,extra_chain_certs=certs,dhparams=dh)"
TLS="from OpenSSL import SSL as s\nfrom mitmproxy.tls import TlsData as Carrier\n"
QUIC="from mitmproxy.proxy.layers import quic as q\n"
def body(prefix,annotation,lines):
    return prefix+"def f(x:"+annotation+"):\n"+''.join("    "+ln+"\n" for ln in lines.splitlines())
def signature(f):
    return (f["provider"],f["family"],f["operation"],f["role"])
CTXFACT=("mitmproxy.net.tls","TLS","tls-policy","context-construction")
SHA=("hashlib","SHA-256","configuration","configuration")
QUICCTOR=("mitmproxy.proxy.layers.quic","TLS/QUIC","tls-policy","context-construction")
QUICVERIFY=("mitmproxy.proxy.layers.quic","TLS/QUIC","tls-policy","verification")
TLSKEY=("OpenSSL.SSL","TLS","tls-policy","key-loading")
TLSCLIENT=("OpenSSL.SSL","TLS","tls-policy","client-configuration")
def matching(src,fact,anchor,op=None):
    return any(signature(f)==fact and src[f["anchorStart"]:f["anchorEnd"]]==anchor and (op is None or src[f["start"]:f["end"]]==op) for f in extract(src)["facts"])
def noconfig(src,fact,anchor=None):
    return not any(signature(f)==fact and (anchor is None or src[f["anchorStart"]:f["anchorEnd"]]==anchor) for f in extract(src)["facts"])
cases=[]
def yes(name,src,fact,anchor,op=None):
    cases.append((name,src,lambda:matching(src,fact,anchor,op)))
def no(name,src,fact,anchor=None):
    cases.append((name,src,lambda:noconfig(src,fact,anchor)))

yes("EX-PY-01-full-server",CTX+SERVER,CTXFACT,"t.create_proxy_server_context",SERVER)
yes("EX-PY-02-full-client",CTX+CLIENT,CTXFACT,"t.create_client_proxy_context",CLIENT)
no("EX-PY-03-partial-signature",CTX+"t.create_proxy_server_context(verify=v)",CTXFACT,"t.create_proxy_server_context")
no("EX-PY-04-opaque-spread",CTX+SERVER[:-1]+",**kw)",CTXFACT,"t.create_proxy_server_context")
no("EX-PY-05-duplicate-key",CTX+SERVER[:-1]+",verify=other)",CTXFACT,"t.create_proxy_server_context")
no("EX-PY-06-lookalike-context","from other.net import tls as t\n"+SERVER,CTXFACT)
no("EX-PY-07-rebound-context",CTX+"t=other\n"+SERVER,CTXFACT)
yes("EX-PY-08-curve-import",CTX+"t.get_curve(name)",("mitmproxy.net.tls","TLS","tls-policy","configuration"),"t.get_curve")
no("EX-PY-09-curve-member-write",CTX+"t.get_curve=fn\nt.get_curve(name)",("mitmproxy.net.tls","TLS","tls-policy","configuration"))
no("EX-PY-10-curve-opaque-escape",CTX+"opaque(t)\nt.get_curve(name)",("mitmproxy.net.tls","TLS","tls-policy","configuration"))
yes("EX-PY-11-default-digest","import hashlib as h\ndef f(d=None):\n if d is None:\n  d=h.sha256\n return d",SHA,"d","d=h.sha256")
no("EX-PY-12-default-nonparameter","import hashlib as h\nif d is None:\n d=h.sha256",SHA)
no("EX-PY-13-guard-unrelated","import hashlib as h\ndef f(d=None):\n if x is None:\n  d=h.sha256",SHA)
no("EX-PY-14-shadow-hashlib","import hashlib as h\ndef f(d=None,h=other):\n if d is None:\n  d=h.sha256",SHA)
no("EX-PY-15-plain-alias","import hashlib as h\ndef f(d=None):\n d=h.sha256",SHA)
yes("EX-PY-16-fresh-carrier",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.ssl_conn.use_privatekey(k)"),TLSKEY,"x.ssl_conn.use_privatekey")
yes("EX-PY-17-known-sibling-read",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nconsume(x.context)\nx.ssl_conn.set_connect_state()"),TLSCLIENT,"x.ssl_conn.set_connect_state")
no("EX-PY-18-annotation-only",body(TLS,"Carrier","x.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-19-wrong-annotation",body(TLS,"Other","x.ssl_conn=s.Connection(c)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-20-foreign-constructor",body(TLS,"Carrier","x.ssl_conn=other.Connection(c)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-21-field-overwritten",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.ssl_conn=other\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-22-owner-alias",body(TLS,"Carrier","y=x\nx.ssl_conn=s.Connection(c)\ny.ssl_conn=other\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-23-field-escaped",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nconsume(x.ssl_conn)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-24-field-member-write",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.ssl_conn.use_privatekey=other\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-25-conditional-rebind",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nif flag:\n    x.ssl_conn=other\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-26-field-deleted",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ndel x.ssl_conn\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-27-field-unknown-call",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.ssl_conn.opaque()\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-28-nested-escape",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nconsume([x.ssl_conn])\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-29-comprehension-escape",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\n[consume(x.ssl_conn) for z in a]\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
yes("EX-PY-30-quic-constructor",QUIC+"q.QuicTlsSettings()",QUICCTOR,"q.QuicTlsSettings")
yes("EX-PY-31-quic-field",body(QUIC,"q.QuicTlsData","x.settings=q.QuicTlsSettings()\nx.settings.verify_mode=mode"),QUICVERIFY,"x.settings.verify_mode","x.settings.verify_mode=mode")
yes("EX-PY-32-quic-local",QUIC+"settings=q.QuicTlsSettings()\nsettings.verify_mode=mode",QUICVERIFY,"settings.verify_mode")
no("EX-PY-33-quic-mutation",body(QUIC,"q.QuicTlsData","x.settings=q.QuicTlsSettings()\nx.settings=other\nx.settings.verify_mode=mode"),QUICVERIFY)
no("EX-PY-34-quic-annotation-only",body(QUIC,"q.QuicTlsData","x.settings=q.QuicTlsSettings()\nx.settings.verify_mode: bool"),QUICVERIFY)
no("EX-PY-35-quic-lookalike","from other import quic as q\na=q.QuicTlsSettings()\na.verify_mode=mode",QUICVERIFY)
no("EX-PY-36-quic-shadow-param",QUIC+"def f(q):\n settings=q.QuicTlsSettings()\n settings.verify_mode=mode",QUICVERIFY)
yes("EX-PY-37-coordinate-bom-crlf","\ufeff"+body(QUIC,"q.QuicTlsData","# 😀\nx.settings=q.QuicTlsSettings()\nx.settings.verify_mode=mode").replace('\n','\r\n'),QUICVERIFY,"x.settings.verify_mode","x.settings.verify_mode=mode")
no("EX-PY-38-carrier-rebind",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx=other\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-39-carrier-whole-escape",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nconsume(x)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
yes("EX-PY-40-receiver-alias",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ny=x.ssl_conn\ny.use_privatekey(k)"),TLSKEY,"y.use_privatekey")
no("EX-PY-41-receiver-alias-escape",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ny=x.ssl_conn\nconsume(y)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
yes("EX-PY-42-quic-config-multiline",QUIC+"settings=q.QuicTlsSettings()\nsettings.verify_mode=(\n mode\n)",QUICVERIFY,"settings.verify_mode","settings.verify_mode=(\n mode\n)")
no("EX-PY-43-sibling-field-alias",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.sibling=x.ssl_conn\nconsume(x.sibling)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-44-container-retained-field",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ny=[x.ssl_conn]\nconsume(y)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-45-bound-method-escape",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ny=x.ssl_conn.use_privatekey\nconsume(y)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-46-nested-mutation",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ndef inner():\n    x.ssl_conn=other\ninner()\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-47-nonlocal-write",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ndef inner():\n    nonlocal x\n    x=other\ninner()\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-48-lambda-capture",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nf=lambda:consume(x.ssl_conn)\nf()\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-49-distinct-branch-constructors",body(TLS,"Carrier","if flag:\n    x.ssl_conn=s.Connection(c)\nelse:\n    x.ssl_conn=s.Connection(d)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-50-late-annotation-rebind",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.ssl_conn.use_privatekey(k)")+"Carrier=other",TLSKEY)
no("EX-PY-51-indirect-carrier-store",body(TLS,"Carrier","source=s.Connection(c)\nx.ssl_conn=source\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-52-dynamic-namespace",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nglobals()\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-53-carrier-dunder-subscript",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.__dict__['ssl_conn']=other\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-54-carrier-dunder-update",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.__dict__.update(ssl_conn=other)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-55-carrier-class-replaced",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.__class__=Other\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-56-carrier-setattr",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.__setattr__('ssl_conn',other)\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-57-carrier-dunder-alias",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nattrs=x.__dict__\nattrs['ssl_conn']=other\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-58-carrier-unknown-method",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nx.change()\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-59-quic-unknown-carrier-method",body(QUIC,"q.QuicTlsData","x.settings=q.QuicTlsSettings()\nx.mutate()\nx.settings.verify_mode=mode"),QUICVERIFY)
yes("EX-PY-60-unrelated-sibling-read",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nconsume(x.context)\nx.ssl_conn.use_privatekey(k)"),TLSKEY,"x.ssl_conn.use_privatekey")
yes("EX-PY-61-unrelated-object-call",body(QUIC,"q.QuicTlsData","x.settings=q.QuicTlsSettings()\nother.mutate()\nx.settings.verify_mode=mode"),QUICVERIFY,"x.settings.verify_mode")
no("EX-PY-62-carrier-mutation-local-receiver-alias",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ny=x.ssl_conn\nx.change()\ny.use_privatekey(k)"),TLSKEY)
no("EX-PY-63-carrier-unknown-method-alias",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\nchange=x.change\nchange()\nx.ssl_conn.use_privatekey(k)"),TLSKEY)
no("EX-PY-64-carrier-dunder-alias-receiver",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ny=x.ssl_conn\nx.__class__=Other\ny.use_privatekey(k)"),TLSKEY)
yes("EX-PY-65-sibling-local-copy",body(TLS,"Carrier","x.ssl_conn=s.Connection(c)\ny=x.context\nconsume(y)\nx.ssl_conn.use_privatekey(k)"),TLSKEY,"x.ssl_conn.use_privatekey")
yes("EX-PY-66-unrelated-object-alias",body(QUIC,"q.QuicTlsData","x.settings=q.QuicTlsSettings()\nf=other.change\nf()\nx.settings.verify_mode=mode"),QUICVERIFY,"x.settings.verify_mode")
results={}
for ident,src,check in cases:
    try:
        out=extract(src)
        assert check()
        assert all(f["evidenceTier"]=="source-only" and 0<=f["start"]<=f["anchorStart"]<f["anchorEnd"]<=f["end"]<=len(src) for f in out["facts"])
        assert out==extract(src)
    except Exception:
        results[ident]={"status":"fail","facts":len(extract(src)["facts"])}
    else:results[ident]={"status":"pass","facts":len(out["facts"])}
print(json.dumps({"tests":results,"pass":sum(x["status"]=="pass" for x in results.values()),"workerSha256":hashlib.sha256(WORKER.read_bytes()).hexdigest()}))
sys.exit(any(x["status"]=="fail" for x in results.values()))
