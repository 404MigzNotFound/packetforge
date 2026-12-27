// Read the captured decisions, never the current ACL. The user can edit a
// rule while an older packet is still in the log.
export function diagnose(packet) {
  const {path,hop,matches,reason,malicious,action}=packet
  const blocked=action==='DROP'
  const arrived=action==='ALLOW'
  const last=path[hop].name
  let i=0
  const steps=path.map((node,index)=>{
    const reached=index<=hop
    const match=reached&&node.type==='firewall'?matches[i++]:null
    const status=!reached?'Not reached':index!==hop?'Forwarded':
      blocked?'Stopped':arrived?'Delivered':'In transit'
    const policy=match?(match.rule?'Rule '+match.rule:'Default')+' · '+match.action:''
    return {name:node.name,type:node.type,status,policy}
  })
  const title=!blocked&&!arrived?'In transit':malicious?
    (blocked?'Threat contained':'Unwanted traffic delivered'):
    (blocked?'Legitimate traffic lost':'Successful delivery')
  const denied=matches.find(m=>m.action==='DROP')
  const cause=denied?'Rule '+denied.rule+' blocked the packet at '+denied.name+'.':
    blocked?(reason||'Stopped at '+last):arrived?'The packet reached '+last+'.':'Last observed at '+last+'.'
  let check='Compare this path with a failed packet going to the same service.'
  if(blocked&&malicious) check='Check that ordinary clients can still reach the service.'
  else if(blocked&&denied) check='Compare the source range, protocol and port with the first matching firewall rule.'
  else if(blocked&&/ARP|gateway/i.test(reason)) check='Check the server mask and return gateway against the client subnet.'
  else if(blocked&&/VLAN/i.test(reason)) check='Check each switch port tag and the permitted direction between VLANs.'
  else if(blocked&&/mapping|listener|service/i.test(reason)) check='Compare the public port with the mapped server address and listening port.'
  else if(blocked) check='Check device settings at the last reached hop, then inspect a fresh packet.'
  else if(arrived&&malicious) check=matches.length?'Look for an earlier allow rule or a default allow decision.':'Check whether this route crosses a firewall.'
  else if(!arrived) check='Open the completed packet in the log to see its final action.'
  return {steps,title,cause,check}
}
