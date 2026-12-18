"""A-F377. Exercise the XMR book when another custodian fulfilled an obligation.
Run with a full revision or WORK. Only the post-acceptance ledger update and book cleanup
are under test. The fold clock, journal, wallet, storage and custody peers are synthetic.
No authorization, signing, foreign payment or live receiver is simulated as a pass.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SRC = 'monerousd-node-zkdag/src/'


def read(rev, rel):
    if rev == 'WORK':
        return (ROOT / SRC / rel).read_text()
    if not re.fullmatch('[a-f0-9]{40}', rev):
        raise ValueError('Expected full revision or WORK')
    return subprocess.check_output(['git', '-C', str(ROOT), '--no-replace-objects', 'show', rev+':'+SRC+rel], text=True)


def method(source, name):
    hit, = re.finditer(r'(?m)^    (?:pub )?fn '+name+r'\(', source)
    return source[hit.start():source.index('\n    }', hit.start())+6]+'\n'


def program(rev):
    peg = read(rev,'peg.rs')
    fold = read(rev,'node/fold.rs')
    lane = read(rev,'xmr_payout.rs')
    accepted = method(peg,'release_confirm')
    effect = accepted[accepted.index('        for nf in released {'):accepted.index('        // A-F114: a swept')]
    settle = method(lane,'settle')
    cleanup = settle[settle.index('        let settled: Vec<[u8; 32]>'):settle.rindex('        notices\n')]
    production = method(fold,'payout_release_final') if 'node.payout_release_final(' in cleanup else ''
    return """
use std::collections::{BTreeMap,HashSet,VecDeque};
type Id=[u8;32];
#[derive(Clone,Default)]
struct Peg { spent_burns:HashSet<Id>, released:HashSet<Id> }
impl Peg {
"""+method(peg,'is_burned')+method(peg,'release_pending')+"""
    fn accepted(&mut self,released:&[Id]) {
"""+effect+"""
    }
}
#[derive(Clone,Default)]
struct Node {
    peg:Peg, objects_fold_journal:VecDeque<(u64,Peg,Option<()>)>,
    spine_stale:bool, served_seq:u64, newest:u64
}
impl Node {
    const SPINE_RING_LEN:usize=64;
    fn peg(&self)->&Peg {&self.peg}
    fn anchor_ring_newest(&self)->u64 {self.newest}
    fn spine_is_stale(&self)->bool {self.spine_stale}
"""+method(fold,'rewind_window_floor')+production+"""
}
#[derive(Clone,Default,Debug,PartialEq)]
struct Book { obligations:BTreeMap<Id,u64>, locks:BTreeMap<Id,u64> }
#[derive(Default)]
struct Lane { book:Book, saved:Option<Book>, writes:u32 }
impl Lane {
    fn save(&mut self){ self.saved=Some(self.book.clone()); self.writes+=1; }
    fn observe(&mut self,node:&Node) {
"""+cleanup+"""
    }
}
fn main(){
    let (a,b)=([1;32],[2;32]);
    let mut n=Node{served_seq:500,newest:499,..Default::default()};
    let mut lane=Lane::default();
    lane.book.obligations.extend([(a,55),(b,34)]);
    lane.book.locks.extend([(a,11),(b,22)]);
    let original=lane.book.clone();
    let hold=|name:&str,l:&mut Lane,node:&Node|{
        l.observe(node);
        assert_eq!(l.book,original,"{name}");
        assert_eq!(l.writes,0,"{name} unexpectedly persisted a change");
        println!("{name}");
    };
    hold("absent history", &mut lane,&n);
    n.peg.spent_burns.extend([a,b]);
    hold("two pending", &mut lane,&n);
    n.objects_fold_journal.push_back((436,n.peg.clone(),None));
    n.peg.accepted(&[a]);
    hold("release can still rewind", &mut lane,&n);
    let mut rewind=n.clone();
    rewind.peg=rewind.objects_fold_journal.pop_back().unwrap().1;
    rewind.served_seq=501; rewind.newest=500;
    hold("release rewound", &mut lane,&rewind);
    let mut jump=n.clone();
    jump.objects_fold_journal.clear();
    jump.served_seq=501; jump.newest=500;
    hold("adoption without evidence", &mut lane,&jump);
    n.served_seq=501;
    hold("fold has not caught up", &mut lane,&n);
    n.newest=500;
    n.spine_stale=true;
    hold("stale spine", &mut lane,&n);
    n.spine_stale=false;
    let mut pending=n.clone();
    pending.peg.spent_burns.insert(a);
    hold("currently owed", &mut lane,&pending);
    lane.observe(&n);
    assert!(!lane.book.obligations.contains_key(&a) && !lane.book.locks.contains_key(&a),
        "A-F377: finalized peer payment still occupies the book");
    assert_eq!(lane.book.obligations.get(&b),Some(&34));
    assert_eq!(lane.book.locks.get(&b),Some(&22));
    assert_eq!(lane.saved.as_ref(),Some(&lane.book));
    println!("peer settlement removes only paid row and lock");
    lane.observe(&n);
    assert_eq!(lane.writes,1);
    println!("repeat observation writes nothing");
}
"""


if __name__=='__main__':
    rev,=sys.argv[1:]
    code=program(rev)
    with tempfile.TemporaryDirectory() as tmp:
        exe=Path(tmp)/'check'
        subprocess.run(['rustc','--edition=2021','-','-o',str(exe)],input=code,text=True,check=True,timeout=15)
        result=subprocess.run([str(exe)],capture_output=True,text=True,timeout=3)
        print(json.dumps(dict(source=rev,program_sha256=hashlib.sha256(code.encode()).hexdigest(),
                              passed=result.stdout.splitlines(),error=result.stderr.strip())))
        sys.exit(int(result.returncode!=0))
