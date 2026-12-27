import test from 'node:test'
import assert from 'node:assert/strict'
import {diagnose} from '../core/diagnosis.js'
import {starter} from '../core/starter.js'
import {Simulation} from '../core/simulation.js'

const path=starter().nodes.slice(0,5)
const base={path,hop:2,action:'DROP',matches:[],malicious:false}
test('recorded rules explain the stop without assigning a verdict to later hops',()=>{
  const p={...base,matches:[{name:'Edge',rule:4,action:'DROP'}]}
  const trace=diagnose(p)
  assert.deepEqual(trace.steps.map(n=>n.status),['Forwarded','Forwarded','Stopped','Not reached','Not reached'])
  assert.equal(trace.steps[2].policy,'Rule 4 · DROP')
  assert.match(trace.cause,/Rule 4 blocked/)
  assert.match(trace.check,/first matching/)
  assert.equal(diagnose({...p,malicious:true}).title,'Threat contained')
})
test('a policy allow followed by a device failure keeps both decisions',()=>{
  const trace=diagnose({...base,hop:3,matches:[{action:'ALLOW',rule:0}],reason:'VLAN 10 → 30 · restricted'})
  assert.equal(trace.steps[2].policy,'Default · ALLOW')
  assert.match(trace.check,/port tag/)
  assert.match(trace.cause,/restricted/)
  assert.match(diagnose({...base,reason:'ARP timeout'}).check,/mask/)
  assert.match(diagnose({...base,reason:'No static mapping'}).check,/listening port/)
})
test('real logs, in-flight packets and an unfiltered path have distinct outcomes',()=>{
  const sim=new Simulation(starter(),{},()=>.33)
  const p=sim.log[0]
  assert.equal(diagnose(p).steps.at(-1).status,'Delivered')
  assert.equal(diagnose({...base,action:'TRANSIT'}).title,'In transit')
  assert.match(diagnose({...base,action:'ALLOW',malicious:true,hop:4}).check,/firewall/)
})
