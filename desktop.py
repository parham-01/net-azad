import base64,json,os,subprocess,sys,tempfile,urllib.request
import tkinter as tk
from tkinter import messagebox
from urllib.parse import urlsplit,parse_qs,unquote

HOME=os.path.join(os.path.expanduser("~"),".netazad")
os.makedirs(HOME,exist_ok=True)
SAVE=os.path.join(HOME,"links.txt")
CORE=os.path.join(getattr(sys,"_MEIPASS",os.path.dirname(os.path.abspath(__file__))),"sing-box.exe" if os.name=="nt" else "sing-box")
proc=None

def b64(s):
    s=s.strip().replace("-","+").replace("_","/")
    return base64.b64decode(s+"="*(-len(s)%4)).decode()

def parse(link):
    if link.startswith("ss://") and "@" not in link:
        link="ss://"+b64(link[5:].split("#")[0])
    u=urlsplit(link.split("#")[0])
    q={k:v[0] for k,v in parse_qs(u.query).items()}
    auth,_,_=u.netloc.rpartition("@")
    user=unquote(auth)
    o={"server":u.hostname,"server_port":u.port}
    tls={"enabled":True,"server_name":q.get("sni",u.hostname)}
    sec=q.get("security")
    if sec=="reality":
        tls["reality"]={"enabled":True,"public_key":q["pbk"],"short_id":q.get("sid","")}
    if sec=="reality" or "fp" in q:
        tls["utls"]={"enabled":True,"fingerprint":q.get("fp","chrome")}
    if u.scheme=="vless":
        o.update(type="vless",uuid=user)
        if q.get("flow"):
            o["flow"]=q["flow"]
        if sec in ("tls","reality"):
            o["tls"]=tls
    elif u.scheme=="trojan":
        o.update(type="trojan",password=user,tls=tls)
    elif u.scheme in ("hy2","hysteria2"):
        o.update(type="hysteria2",password=user,tls=tls)
    elif u.scheme=="ss":
        c=user if ":" in user else b64(user)
        m,_,p=c.partition(":")
        o.update(type="shadowsocks",method=m,password=p)
    else:
        raise ValueError(u.scheme)
    t=q.get("type","tcp")
    if t=="ws":
        o["transport"]={"type":"ws","path":q.get("path","/"),"headers":{"Host":q.get("host",u.hostname)}}
    elif t=="grpc":
        o["transport"]={"type":"grpc","service_name":q.get("serviceName","")}
    elif t not in ("tcp","raw"):
        raise ValueError(t)
    return o

def links():
    return [x.strip() for x in box.get("1.0","end").splitlines() if x.strip()]

def expand(items):
    out=[]
    for x in items:
        if x.startswith("http"):
            body=urllib.request.urlopen(x,timeout=15).read().decode().strip()
            out+=(body if "://" in body else b64(body)).split()
        else:
            out.append(x)
    return out

def config(mode):
    cfg={"log":{"level":"warn"},
        "dns":{"servers":[{"type":"https","tag":"doh","server":"1.1.1.1"}]},
        "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":2080}],
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"final":"direct","default_domain_resolver":"doh"}}
    if mode in (1,2):
        key="tls_fragment" if mode==1 else "tls_record_fragment"
        cfg["route"]["rules"]=[{"action":"sniff"},{"action":"route-options",key:True}]
    if mode==0:
        obs=[]
        for x in expand(links()):
            try:
                o=parse(x)
                o["tag"]="p%d"%len(obs)
                obs.append(o)
            except Exception:
                pass
        if not obs:
            raise ValueError("کانفیگ معتبری نیست")
        cfg["outbounds"]=obs+[{"type":"urltest","tag":"auto","outbounds":[o["tag"] for o in obs]}]
        cfg["route"]["final"]="auto"
    return cfg

def stop():
    global proc
    if proc:
        proc.terminate()
        proc=None
    status.set("خاموش")

def start():
    global proc
    stop()
    try:
        path=os.path.join(HOME,"config.json")
        with open(path,"w",encoding="utf-8") as f:
            json.dump(config(mode.get()),f)
        with open(SAVE,"w",encoding="utf-8") as f:
            f.write("\n".join(links()))
        flags=0x08000000 if os.name=="nt" else 0
        proc=subprocess.Popen([CORE,"run","-c",path,"-D",HOME],creationflags=flags)
        root.after(1500,lambda:status.set("روشن: 127.0.0.1:2080" if proc and proc.poll() is None else "خطا در اجرا"))
    except Exception as e:
        messagebox.showerror("Net Azad",str(e))

root=tk.Tk()
root.title("Net Azad")
root.geometry("460x520")
root.configure(bg="#0B0E18")
style={"bg":"#0B0E18","fg":"#E8ECF8"}
tk.Label(root,text="Net Azad",font=("",24,"bold"),**style).pack(pady=8)
status=tk.StringVar(value="خاموش")
tk.Label(root,textvariable=status,**style).pack()
mode=tk.IntVar(value=0)
for i,n in enumerate(["کانفیگ‌های من","تکه کردن TLS","تکه کردن رکورد TLS","DNS امن (DoH)"]):
    tk.Radiobutton(root,text=n,variable=mode,value=i,selectcolor="#171C2E",**style).pack()
tk.Label(root,text="کانفیگ‌ها (هر خط یکی)",**style).pack()
box=tk.Text(root,height=8,bg="#171C2E",fg="#E8ECF8",insertbackground="white")
box.pack(fill="x",padx=16)
if os.path.exists(SAVE):
    with open(SAVE,encoding="utf-8") as f:
        box.insert("1.0",f.read())
tk.Button(root,text="اتصال",command=start).pack(fill="x",padx=16,pady=6)
tk.Button(root,text="قطع",command=stop).pack(fill="x",padx=16)
root.protocol("WM_DELETE_WINDOW",lambda:(stop(),root.destroy()))
root.mainloop()
