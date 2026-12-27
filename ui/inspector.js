import {diagnose} from '../core/diagnosis.js'
import {portName} from '../core/ports.js'
import {icon} from './icons.js'
import {$,esc,show} from './modal.js'

export function inspect(app,p,back) {
  const trace=diagnose(p)
  const values=[['Source IP',p.srcIP],['Destination IP',p.dstIP],['Protocol',p.protocol],['Destination port',p.port??'—'],['Payload',p.payload],['Traffic',p.malicious?'Malicious':'Normal']]
  if(p.original) values.push(['Before translation',p.original])
  if(p.vlan) values.push(['VLAN',p.vlan])
  if(p.reason) values.push(['Device decision',p.reason])
  show('Packet #'+String(p.id).padStart(5,'0'),'box',`
    <section class="diagnosis">
      <h3>${esc(trace.title)}</h3><p>${esc(trace.cause)}</p>
      <ol aria-label="Packet route">${trace.steps.map(step=>`
        <li class="${step.status==='Stopped'?'halt':step.status==='Not reached'?'missed':''}">
          <img src="./assets/${step.type}.svg?studio=3" alt="">
          <span>${esc(step.name)}${step.policy?'<small>'+esc(step.policy)+'</small>':''}</span>
          <strong>${step.status}</strong>
        </li>`).join('')}</ol>
      <details><summary>What should I check?</summary><p>${esc(trace.check)}</p></details>
    </section>
    <dl>${values.map(([name,value])=>'<dt>'+name+'</dt><dd>'+esc(value)+'</dd>').join('')}
    <dt>Action</dt><dd class="${p.action}">${p.action}</dd></dl>
    ${p.ports?.length?'<h3>Hardware ports</h3><p class="path">'+p.ports.map(({from,to},i)=>
      esc(p.path[i].name)+' '+portName(p.path[i],from)+' → '+esc(p.path[i+1].name)+' '+portName(p.path[i+1],to)).join('<br>')+'</p>':''}
    <footer>${back?'<button class="metal" id="from-port">Back to port</button>':''}<button id="from-packet" class="metal">${icon('shield',16)} Firewall rules</button></footer>`)
  if(back) $('from-port').onclick=back
  $('from-packet').onclick=()=>app.firewall(p.path.find(n=>n.type==='firewall' && app.sim.net.nodes.includes(n)))
}
