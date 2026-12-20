"""Read local Git objects and the worktree without printing secrets, paths or commit messages."""
import subprocess,json,re,hashlib,collections,argparse,sys
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("repo",type=Path)
args=p.parse_args()
root=args.repo.resolve()
def git(*a):
    return subprocess.check_output(["git","-C",str(root),*a])
patterns={
 "private_key":rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED |PGP )?(?:PRIVATE KEY|PRIVATE KEY BLOCK)-----",
 "access_token":rb"(?:gh[pousr]_[A-Za-z0-9]{28,}|github_pat_[A-Za-z0-9_]{45,}|xox[baprs]-[A-Za-z0-9-]{15,}|AKIA[A-Z0-9]{16}|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{8,}|sk-[A-Za-z0-9_-]{28,})",
 "authorization":rb"(?i)(?:authorization|proxy-authorization)[ \t]*:[ \t]*(?:Basic|Bearer|Splunk)\s+[a-z0-9+/_.=-]{10,}",
 "secret_literal":rb"""(?im)(?:password|passwd|passphrase|api[_-]?key|token|secret|\xd0\xbf\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8c)["']?[ \t]*[=:][ \t]*["']?[A-Za-z0-9_@!#%^+./=-]{7,}""",
 "embedded_credentials":rb"(?i)https?://[^/ :\s]{1,60}:[^/ @\s]{3,}@",
 "private_record":rb'(?m)^\s*\{.{0,100000}"(?:expected_class|ground_truth|variant_group|expected_route)"\s*:\s*["{]',
 "control_seed":rb'(?i)"seed"\s*:\s*(?:\d{5,}|"[a-z0-9+/=-]{16,}")',
 "raw_source":rb'(?mi)^(?:<Event xmlns=|\{.*"category"\s*:\s*"(?:SignInLogs|UserRiskEvents)"[,\}])',
 "archive_or_binary":rb"^(?:PK\x03\x04|\x1f\x8b\x08|MZ\x90|SQLite format 3|7z\xbc\xaf|version https://git-lfs.github.com/spec/)"
}
compiled={k:re.compile(v) for k,v in patterns.items()}
risky=re.compile(r"(?i)(?:^|/)(?:review|pki|raw|private|normalized|__pycache__|control(?:11)?_[ab])/|(?:^|/)(?:seed|id_rsa|id_ed25519|\.env|.*\.observed\.jsonl)$|\.(?:pem|pfx|key|secret|db|evtx|tmp|bak|log|pyc|tgz|zip|deb|part)$")
findings=[]
def hit(scope,kind,b):
    findings.append((scope,kind,hashlib.sha256(b).hexdigest()[:12]))
def scan(scope,b):
    for k,r in compiled.items():
        for match in r.finditer(b):
            if k=="secret_literal" and match.group().lower()==b"secret=read-host":continue
            hit(scope,k,b)
            break
def pathcheck(scope,name):
    if risky.search(name):hit(scope,"sensitive_path",name.encode())
objs=git("cat-file","--batch-all-objects","--batch-check=%(objectname) %(objecttype)").decode().splitlines()
counts=collections.Counter()
historic=set()
for line in objs:
    oid,kind=line.split()
    counts[kind]+=1
    if kind in ("blob","commit","tag"):scan("git",git("cat-file",kind,oid))
    if kind=="commit":
        for name in git("ls-tree","-rz","--name-only",oid).decode("utf8","replace").split("\0"):
            if name:historic.add(name)
for name in historic:pathcheck("git",name)
files=0
for f in root.rglob("*"):
    if ".git" in f.relative_to(root).parts:continue
    if f.is_symlink():hit("worktree","symlink",f.name.encode());continue
    if not f.is_file():continue
    files+=1
    pathcheck("worktree",f.relative_to(root).as_posix())
    scan("worktree",f.read_bytes())
print(json.dumps(dict(head=git("rev-parse","HEAD").decode().strip(),objects=counts,paths_in_history=len(historic),
  worktree_files=files,checks=list(patterns)+["sensitive_path","symlink"],findings=findings),indent=2))
sys.exit(bool(findings))
