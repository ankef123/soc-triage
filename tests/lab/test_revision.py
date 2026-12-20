"""Offline test suite. No credentials or index writes."""
import hashlib, json, shutil, tempfile, unittest, sys, csv, io, contextlib, collections, random
from unittest.mock import patch
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"scripts/lab"))
import admin,context11,generate11
DATA=ROOT/"datasets/model/v1.1"
def sha(b):return hashlib.sha256(b).hexdigest()

class ImportTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest=Path(tmp.name)/"dev11-auth.jsonl"
        self.receipt=Path(tmp.name)/"receipt"
        self.b=b'{"dataset_id":"dev11","event_id":"x","n":1}\n'
        self.dest.write_bytes(self.b)
        self.receipt.write_text(sha(self.b))
        self.row=dict(index="lab_auth_model",sourcetype="lab:model:auth",source=str(self.dest),
                      dataset_id="dev11",event_id="x",raw_digest=sha(self.b.rstrip()),batch_size="1")
    def check(self,rows,expected_error=True,initial=False):
        with patch.object(admin,"query",return_value=rows),patch.object(admin,"call") as write:
            with contextlib.redirect_stdout(io.StringIO()):
                if expected_error:
                    with self.assertRaises(ValueError):self.runcheck(initial)
                else:self.runcheck(initial)
            write.assert_not_called()
    def runcheck(self,initial):
        admin.verify_batch(self.b,"dev11","lab_auth_model","lab:model:auth",self.dest,self.receipt,initial)
    def test_exact_skip(self):self.check([self.row],False)
    def test_changed_same_count(self):
        self.b=self.b.replace(b":1",b":2")
        self.dest.write_bytes(self.b)
        self.check([self.row])
    def test_missing_receipt(self):
        self.receipt.unlink()
        self.check([self.row])
        self.check([self.row],initial=True)
        self.check([])
    def test_bad_receipt(self):
        for bad in (b"",b"not a hash",b"0"*64):
            self.receipt.write_bytes(bad)
            self.check([self.row])
    def test_changed_index_content_and_scope(self):
        for key in ("index","source","dataset_id","sourcetype","event_id","raw_digest","batch_size"):
            self.check([{**self.row,key:"2"}])
    def test_partial_or_duplicate(self):
        self.check([])
        self.check([{**self.row,"batch_size":2}]*2)
    def test_first_once_only(self):
        self.receipt.unlink()
        with patch.object(admin,"query",side_effect=[[],[self.row]]),patch.object(admin,"call") as send,patch.object(admin.time,"sleep"),contextlib.redirect_stdout(io.StringIO()):
            self.runcheck(True)
            send.assert_called_once()
        self.assertEqual(self.receipt.read_text(),sha(self.b))
        self.check([self.row],False,True)
    def test_timeout_keeps_reservation(self):
        self.receipt.unlink()
        with patch.object(admin,"query",return_value=[]),patch.object(admin,"call"),patch.object(admin.time,"sleep"),self.assertRaises(TimeoutError):self.runcheck(True)
        self.check([],initial=True)
class ContextTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d=Path(tmp.name)/"sample"
        shutil.copytree(DATA/"dev11",self.d)
        self.f=self.d/"lookups/ti_snapshot.csv"
        self.ns=self.f.read_text().splitlines()[1].split(',')[1]
    def update(self,fn):
        with self.f.open() as stream:rows=list(csv.DictReader(stream))
        for r in rows:fn(r)
        with self.f.open("w",newline="") as stream:
            w=csv.DictWriter(stream,fieldnames=rows[0].keys());w.writeheader();w.writerows(rows)
        path=self.d/"manifest.json"
        m=json.loads(path.read_bytes());m["sha256"]["lookups/ti_snapshot.csv"]=sha(self.f.read_bytes())
        path.write_text(json.dumps(m))
    def select(self,ds="dev11",ns=None):
        return context11.snapshot(self.d,ds,ns or self.ns,sha((self.d/"manifest.json").read_bytes()))
    def test_dataset_episode(self):
        self.assertTrue(all(x[:2]==["dev11",self.ns] for x in self.select()))
        with self.assertRaises(ValueError):self.select("pilot11")
        with self.assertRaises(ValueError):self.select(ns="0"*16)
    def test_cutoff(self):
        self.assertTrue(any(x[2]=="ti_snapshot" for x in self.select()))
        self.update(lambda r:r.update(observed_at="2099-01-01T00:00:00Z"))
        self.assertFalse(any(x[2]=="ti_snapshot" for x in self.select()))
    def test_late_arrival(self):
        self.update(lambda r:r.update(available_at="2099-01-01T00:00:00Z"))
        self.assertFalse(any(x[2]=="ti_snapshot" for x in self.select()))
    def test_no_labels(self):
        self.update(lambda r:r.update(response="benign"))
        with self.assertRaises(ValueError):self.select()
        self.update(lambda r:r.update(response="clean",expected_class="unknown"))
        with self.assertRaises(ValueError):self.select()
    def test_tamper(self):
        self.f.write_bytes(self.f.read_bytes()+b"\n")
        with self.assertRaises(ValueError):self.select()
class DesignTests(unittest.TestCase):
    def test_strata_without_control_generation(self):
        cards=generate11.read_cards(ROOT/"docs/Исследование задачи 3.md")
        # Only the public template inventory, no evaluation subjects or private seed.
        self.assertEqual(len(cards),24)
        self.assertEqual(len({(k[:2],v[1]) for k,v in cards.items()}),9)
    def test_pair_plan_on_dummy_cards(self):
        # Exercise only quota assignment with fictitious cards. No events or passports.
        fake={p+"-dummy-"+c:(None,c,None,None) for p in ("BF","AU","ED")
              for c in ("benign","suspicious","unknown")}
        groups=list(generate11.groups(fake,random.Random(1)))
        self.assertEqual(len(groups),90)
        self.assertEqual(len({g for _,g,_ in groups}),90)
        self.assertEqual(collections.Counter(k for k,_,_ in groups),{k:10 for k in fake})
    def test_legacy_template_regression(self):
        for ds,n in [("dev11",24),("pilot11",10)]:
            plan=json.loads((DATA/"checks"/(ds+".json")).read_bytes())
            self.assertEqual(sum(bool(x['expected']) for x in plan.values()),n)
            rows=[json.loads(line) for line in (DATA/ds/"auth.jsonl").read_bytes().splitlines()]
            for ns,x in plan.items():
                if x['template'] not in ("N5","AU-05","AU-07"):continue
                logins=[r for r in rows if r["namespace"]==ns and r["kind"]=="login"]
                self.assertEqual(len(logins),1)
                self.assertEqual(logins[0]["idp_risk_event"],"none" if x["template"]=="N5" else "anonymizedIPAddress")
if __name__=="__main__":unittest.main(verbosity=2)
