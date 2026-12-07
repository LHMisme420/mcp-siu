import sys,json,subprocess,threading
log=open(sys.argv[1],"w")
p=subprocess.Popen(sys.argv[2:],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
def rec(d,f):
 log.write(json.dumps(dict(session="tap1",dir=d,frame=f.rstrip()))+chr(10))
 log.flush()
def up():
 for ln in sys.stdin.buffer:
  rec("c",ln.decode("utf-8","replace"))
  p.stdin.write(ln)
  p.stdin.flush()
def down():
 for ln in iter(p.stdout.readline,b""):
  rec("s",ln.decode("utf-8","replace"))
  sys.stdout.buffer.write(ln)
  sys.stdout.buffer.flush()
t=threading.Thread(target=down)
t.start()
up()
p.stdin.close()
t.join()
