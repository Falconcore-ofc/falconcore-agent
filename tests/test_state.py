import os
from falconcore_agent.detection import Finding
from falconcore_agent.state import AgentState, walk_files


def _f(key):
    return Finding("process", "r", "high", "t", key)


def test_dedup_and_realert(tmp_path):
    st = AgentState(str(tmp_path / "s.json"), realert_seconds=100)
    assert len(st.filter_new([_f("a"), _f("b")], now=1000)) == 2
    assert st.filter_new([_f("a"), _f("b")], now=1050) == []
    assert [f.key for f in st.filter_new([_f("a")], now=1101)] == ["a"]


def test_state_persists(tmp_path):
    p = str(tmp_path / "s.json")
    st = AgentState(p)
    st.filter_new([_f("a")]); st.save()
    assert AgentState(p).filter_new([_f("a")]) == []


def test_hash_cache_rehashes_on_change(tmp_path):
    f = tmp_path / "doc.txt"; f.write_text("one")
    st = AgentState(str(tmp_path / "s.json"))
    h1 = st.hash_for(str(f))
    assert st.hash_for(str(f)) == h1
    f.write_text("two!"); os.utime(f, ns=(1, 10**18))
    assert st.hash_for(str(f)) != h1


def test_walk_skips_hidden_and_junk(tmp_path):
    (tmp_path / "a.pdf").write_text("x")
    (tmp_path / ".secret").write_text("x")
    (tmp_path / "node_modules").mkdir(); (tmp_path / "node_modules" / "m.js").write_text("x")
    (tmp_path / "sub").mkdir(); (tmp_path / "sub" / "b.docx").write_text("x")
    names = sorted(os.path.basename(p) for p, _ in walk_files([str(tmp_path)]))
    assert names == ["a.pdf", "b.docx"]
