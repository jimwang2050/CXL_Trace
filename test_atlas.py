"""Run python3 -B test_atlas.py. Node is used to exercise the browser model."""
import html
import subprocess
from pathlib import Path
from typing import List
from cxl_trace_gen import Gen, Ev, check

atlas = Path('cxl32-trace-atlas.html').read_text()
code = atlas.split('<pre><code>def check(', 1)[1].split('</code>', 1)[0]
namespace = dict(Ev=Ev, List=List)
exec(html.unescape('def check(' + code), namespace)
g = Gen()
for verify in (check, namespace['check']):
    for name in g.FLOWS:
        errors = verify(getattr(g, name)())
        assert not errors, (name, errors)
    for channel in ('H2D.Data', 'D2H.Data'):
        errors = verify([e for e in g.cache_rd_own() if e.ch != channel])
        assert channel in str(errors), errors
    assert 'S2M.NDR' in str(verify(g.hdm_h_write()[:1]))
    bi = g.hdm_db_read()
    next(e for e in bi if e.ch == 'M2S.BIRsp').bitag = 'wrong'
    assert '规则5' in str(verify(bi))
    assert '规则3' in str(verify(g.hdm_d_read()[::-1]))
    read = g.hdm_h_read()
    other = g.hdm_h_read()
    for event in other:
        if event.addr:
            event.addr = 'Y'
    assert not verify(read + other)
    assert '重用' in str(verify(read[:1] + other))
    assert '不可判定' in str(verify(read[:1], complete=False))
    assert '规则15' in str(verify([g.mem_spec_rd()[-1]]))
    assert not verify(g.mem_spec_rd()[:1])
print('CLI + embedded checker OK')
subprocess.run(['node', '-e', """
const source = require('fs').readFileSync('cxl32-sim.html','utf8');
const model = source.split('<script>').find(x=>x.includes('function stateCheck'));
const api = Function(model.slice(model.indexOf('var LAT'), model.indexOf('  function cut')) +
  'return {FLOWS,build,check}')();
for (const [key,flow] of Object.entries(api.FLOWS)) {
  const errors=api.check(api.build(key,'none'),flow);
  if(errors.length) throw Error(key+errors);
}
for (const ch of ['H2D.Data','D2H.Data']) {
  const events=api.build('cache_rd_own','none').filter(e=>e.ch!==ch);
  if (!api.check(events,api.FLOWS.cache_rd_own).length) throw Error(ch);
}
console.log(Object.keys(api.FLOWS).length, 'browser flows OK');
"""], check=True)
for verify in (check, namespace['check']):
    for version, result in [('V1', ''), ('V0', '数据版本'), ('', '不可判定')]:
        events = g.cache_rd_own()
        data = next(e for e in events if e.ch == 'H2D.Data')
        data.version = version
        errors = verify(events, expected_versions={data.addr: 'V1'})
        assert (result in str(errors) if result else not errors), errors
    assert verify([Ev(0, "D2H.Req", "Unknown", cqid="1")])[0].startswith("[未支持]")
print('version and unsupported checks OK')
for injection, flows in g.INJECT_FOR.items():
    for flow in flows:
        assert check(g.build(flow, injection)), (injection, flow)
for marker in ('id="s7-5"', 'id="s8-3"', 'id="s12-2"', '首读自测', 'CQID=0x2A · requester'):
    assert marker in atlas
for obsolete in ('UQID 对应本次响应', 'S2M DRS : MemData（可能被丢弃）', 'complete_direct()'):
    assert obsolete not in atlas
print('injection and atlas checks OK')
