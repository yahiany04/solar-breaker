"use strict";
const $=id=>document.getElementById(id), local=location.port==="18080"&&["127.0.0.1","localhost"].includes(location.hostname);
const names={baseline:"Baseline",defended:"Firewall",secure:"Firewall + TLS"};
const info={baseline:"Both networks can reach the controller on port 1502. Only the operator sends commands.",defended:"The firewall permits the operator on port 1502. It refuses the corporate network.",secure:"The firewall permits only the operator on port 802. A gateway checks both certificates before passing a command."};
const modes=Object.keys(names), modeButtons=[...document.querySelectorAll("[data-mode]")];
const value=n=>Number.isFinite(n)?n.toFixed(2)+" ms":"No data";
let summary, timeline=[], index=0, playing=false, busy=false, polling=false, current, examples=[], recent=[], state="UNKNOWN";
async function get(path){
 const r=await fetch(path,{cache:"no-store",signal:AbortSignal.timeout(8000)});
 if(!r.ok)throw Error("Could not read "+path);
 return r.json()
}
function message(text,warn=false){
 $("path").textContent=text;$("path").classList.toggle("warn",warn)
}
function drawState(mode,actual,time){
 current=mode;state=actual;
 $("actual").textContent=actual;
 $("time").textContent=(local?"Local · ":"Recorded · ")+time.slice(11,19)+" UTC";
 $("blade").style.visibility=actual==="UNKNOWN"?"hidden":"visible";
 $("blade").setAttribute("d",actual==="CLOSED"?"M251 75L311 75":"M251 75L307 36");
 $("flow").textContent=actual==="OPEN"?"Isolated":actual==="CLOSED"?"Connected":"Unknown";
 $("explain").textContent=info[mode]||"No current reading.";
 $("network").textContent=info[mode]||"Waiting for policy.";
 modeButtons.forEach(b=>{b.classList.toggle("on",b.dataset.mode===mode);b.setAttribute("aria-pressed",b.dataset.mode===mode)});
 document.querySelector('[data-do="identity"]').hidden=mode!=="secure";
 document.querySelectorAll("tr[data-row]").forEach(r=>r.classList.toggle("active",r.dataset.row===mode));
 enable()
}
function enable(){
 $("run").disabled=local?(busy||state!=="OPEN"):!timeline.length;
 if(local)$("run").textContent=busy?"Checking…":state==="CLOSED"?"Open breaker to run tests":"Run all checks";
 for(const btn of document.querySelectorAll("[data-do], [data-mode]")){
  const a=btn.dataset.do;
  btn.disabled=local&&(busy||!current||btn.dataset.mode===current||a===state||(["OPEN","CLOSED"].includes(a)&&state==="UNKNOWN"))
 }
}
function table(s){
 summary=s;
 const t=document.createElement("table");
 function line(items,head,key){
  const tr=t.insertRow();if(key)tr.dataset.row=key;
  for(const v of items){const cell=document.createElement(head?"th":"td");cell.textContent=v;tr.append(cell)}
 }
 line(["Policy","Blocked","Changes","Median"],true);
 for(const k of modes){const r=s[k];line([names[k],r.denied+"/20",r.success+"/"+r.attempts,value(r.median_ms)],false,k)}
 $("metrics").replaceChildren(t);
 $("source").textContent=s.time.slice(0,10)+" · "+s.time.slice(11,19)+" UTC";
 $("sample").textContent=s.fixtures.unexpected_alerts+"/20 unexpected records flagged. "+s.fixtures.normal_alerts+"/20 normal records flagged.";
 $("live").textContent="In the measured run, the monitor saw "+s.observed_cleartext_writes+" cleartext writes and raised "+s.live_alerts+" alerts. The gateway counted "+s.gateway_writes+" writes after decryption.";
 $("cert").textContent="Missing certificate: "+(s.certificates.missing.rejected?"rejected":"review")+". Untrusted certificate: "+(s.certificates.untrusted.rejected?"rejected":"review")+". Direct operator access to port 1502 under TLS: "+s.plaintext_from_hmi+".";
 $("monitor").textContent="Encrypted commands are checked at the gateway. The network monitor cannot see inside TLS."
}
function feed(items){
 const ul=$("events");ul.replaceChildren();
 for(const e of items.slice(0,12)){
  const li=document.createElement("li"),time=document.createElement("small");
  time.textContent=e.time.slice(11,23)+" UTC · "+names[e.mode];li.className=e.kind;
  li.append(time,document.createTextNode(e.message));ul.append(li)
 }
 if(!items.length)ul.textContent="No manual actions yet. Select a policy and test corporate access."
}
function describe(e){
 switch(e.kind){
 case "policy":return names[e.mode]+" selected. Starting "+e.state+" on port "+e.port+".";
 case "connection":return "Corporate check "+e.trial+"/20 · TCP "+e.port+" · "+e.outcome+". Rule counter +"+e.rule_packet_delta+".";
 case "network":return e.connected+" connected, "+e.denied+" blocked, "+e.inconclusive+" inconclusive.";
 case "command":return "Operator "+e.trial+"/30 · "+e.previous+" → requested "+e.request+" → read "+(e.observed||"unknown")+" · "+value(e.elapsed_ms)+(e.transition?".":" · unconfirmed.");
 case "identity":return e.identity+" certificate · "+(e.rejected?"rejected":"check logs")+" · "+e.forwarded+" commands forwarded.";
 case "direct":return "Direct unencrypted connection from the operator · "+e.status+".";
 case "measure":return e.success+"/"+e.attempts+" confirmed changes. Median "+value(e.median_ms)+".";
 case "monitor":return e.live+" plain writes observed, "+e.gateway+" gateway writes. "+e.alerts+" live alerts.";
 default:return "No event."
 }
}
function eventLine(e){
 return {...e,message:describe(e),kind:(e.outcome==="connected"||e.outcome==="inconclusive"||e.transition===false)?"warn":"info"}
}
let lastSignal="",batch=[],batchMode="";
function signalView(e,actual,rows=[]){
 const mode=e?.mode||current;
 const key=[e?.time,e?.kind,mode,actual,rows.length,summary?.run].join("/");
 if(key===lastSignal)return;
 lastSignal=key;
 const secure=mode==="secure",k=e?.kind;
 const check=secure?"TLS gateway":"Firewall";
 let nodes=["Operator screen",names[mode]||"Unavailable","Coil 1",actual];
 let blocked=false,desc="Current breaker reading. Choose a check to follow its path.";
 if(k==="connection"||k==="network"){
  blocked=k==="network"?e.denied>0:e.outcome==="denied";
  const status=k==="network"?e.connected+" accepted · "+e.denied+" blocked":blocked?"Blocked":e.outcome==="connected"?"Connected":"Inconclusive";
  nodes=["Office computer",status,"No command",actual];
  desc="TCP access check only. "+(k==="connection"?"Port "+e.port+" · firewall counter +"+e.rule_packet_delta+". ":"")+"No breaker command was sent.";
 }else if(k==="command"){
  nodes=["Request "+e.request,secure?"TLS · 802":"Modbus · 1502",e.previous+" → "+(e.observed||"unknown"),e.transition?value(e.elapsed_ms):"Unconfirmed"];
  desc=e.transition?"Coil 1 changed to the requested position. The last value is the time from write to confirmation.":"No confirmed change. Inspect the activity log.";
 }else if(k==="identity"){
  blocked=e.rejected;
  nodes=[e.identity+" certificate",blocked?"Rejected":"Review",e.forwarded+" forwarded",actual];
  desc="The gateway checked the certificate before any operator action.";
 }else if(k==="measure"||k==="monitor"||k==="complete"){
  nodes=["Operator trials",check,rows.filter(t=>t.transition).length+" confirmed",actual];
  desc="Each bar below represents one measured write and feedback check.";
 }else if(!mode){nodes=["Unavailable","—","—","UNKNOWN"];desc="No fresh controller reading."}
 $("signalName").textContent=(local?"Live":"Recorded")+" signal path";
 $("signalTime").textContent=(e?.time||"").slice(11,23)+(e?.time?" UTC":"");
 ["fromNode","gateNode","plcNode","replyNode"].forEach((id,i)=>$(id).textContent=nodes[i]);
 $("signalNote").textContent=desc;
 $("signal").classList.toggle("stopped",!!blocked);
 const route=$("signal").querySelector(".route");
 route.classList.remove("pulse-on");
 if(k&&k!=="reading"&&k!=="complete"){void route.offsetWidth;route.classList.add("pulse-on")}
 $("samples").replaceChildren();
 const changes=rows.slice(-30);
 for(let i=0;i<30;i++){
  const v=changes[i],bar=document.createElement("span");
  if(v){
   bar.className=v.transition?"confirmed":"missed";
   bar.style.height=Math.min(100,Math.max(18,(v.elapsed_ms||0)*2.5))+"%";
   bar.title="Trial "+v.trial+" · "+v.request+" · "+value(v.elapsed_ms);
  }
  $("samples").appendChild(bar);
 }
 $("samplesLabel").textContent=(names[mode]||"No policy")+" · measured trials";
 $("sampleCount").textContent=changes.length+"/30";
}
function display(e,items,actual){
 const entry=eventLine(e);
 drawState(e.mode,actual,e.time);message(entry.message,entry.kind==="warn");feed(items);
 if(local){
  if(e.kind==="policy"||batchMode!==e.mode){batch=[];batchMode=e.mode}
  if(e.kind==="command")batch.push(e);
  signalView(e,actual,batch);
 }else signalView(e,actual,timeline.slice(0,index+1).filter(t=>t.mode===e.mode&&t.kind==="command"));
 $("reading").textContent=e.kind==="command"?"Request "+e.request+" · feedback "+(e.observed||"unknown")+" · "+value(e.elapsed_ms):"Feedback coil 1 · "+actual
}
function move(n){
 index=Math.max(0,Math.min(timeline.length-1,n));const e=timeline[index];
 $("step").value=index;$("position").textContent=(index+1)+" of "+timeline.length;
 $("prev").disabled=index===0;$("next").disabled=index===timeline.length-1;
 let prior=timeline.slice(0,index+1).reverse();
 const last=prior.find(v=>["policy","command"].includes(v.kind));
 display(e,prior.slice(0,10).map(eventLine),last.kind==="command"?last.observed||"UNKNOWN":last.state)
}
let timer;
function pause(){
 clearTimeout(timer);playing=false;$("run").textContent=index===timeline.length-1?"Replay from start":"Play recorded run"
}
function play(){
 if(playing){pause();return}
 if(index===timeline.length-1)move(0);
 playing=true;$("run").textContent="Pause replay";
 function advance(){
  if(index===timeline.length-1){pause();return}
  move(index+1);
  timer=setTimeout(advance,["command","connection"].includes(timeline[index].kind)?140:1000)
 }
 advance()
}
function refresh(d){
 if(!summary||summary.run!==d.summary.run)table(d.summary);
 drawState(d.mode,d.state,d.updated);feed(d.history);
 const latest=d.history[0];
 signalView(d.signal||{kind:latest?.action==="compare"?"complete":"reading",mode:d.mode,time:d.updated},d.state,d.trials||[]);
 $("reading").textContent=d.state==="UNKNOWN"?"Feedback unavailable":"Feedback coil 1 · "+d.state+" · OpenPLC";
 $("monitor").textContent="Since startup: "+d.live.count+" cleartext writes observed. "+d.live.alarms+" alerts."+(d.live.latest?" Last alert: "+d.live.latest.alert+" from "+d.live.latest.source+" at "+d.live.latest.time:"");
 $("monitor").classList.toggle("alarm",d.live.alarms>0);
 $("securityCounts").hidden=false;
 $("securityCounts").textContent="Office packets "+(d.mode==="baseline"?"allowed":"blocked")+" since policy change: "+d.live.rule_packets+". Since startup: "+d.live.gateway_writes+" TLS writes, "+d.live.rejected+" rejected sessions. Commands denied at gateway: "+d.live.policy_denials+".";
 $("passiveTest").hidden=!d.live.test_total;
 $("passiveTest").textContent="Detector self-test: "+d.live.test_hits+"/"+d.live.test_total+" source warnings. A second rule treats every sender as untrusted. These are test warnings only.";
 if(d.history.length)message(d.history[0].message,d.history[0].kind==="warn");
 else message("Select Test corporate access, then close and reopen the breaker.");
 $("origin").textContent="LOCAL LAB  /  "+(d.state==="UNKNOWN"?"NO FEEDBACK":"CONNECTED")
}
async function examplesFromCSV(){
 const r=await fetch("fixtures.csv",{cache:"no-store"});if(!r.ok)throw Error("Samples unavailable");
 const rows=(await r.text()).trim().split(/\r?\n/).slice(1).map(v=>v.split(","));
 examples=[rows.find(r=>r[1]==="False"),rows.find(r=>r[1]==="True")];
 if(!examples.every(Boolean))throw Error("Missing samples");
}
async function compare(resp){
 const reader=resp.body.pipeThrough(new TextDecoderStream()).getReader();
 let pending="",done=false;recent=[];
 $("origin").textContent="LOCAL LAB  /  TESTS RUNNING";
 while(true){
  const part=await reader.read();if(part.done)break;
  pending+=part.value;
  const lines=pending.split("\n");pending=lines.pop();
  for(const line of lines){
   if(!line)continue;const e=JSON.parse(line);
   if(e.kind==="failure")throw Error(e.message);
   if(e.kind==="done"){done=true;refresh(e.data);await examplesFromCSV();continue}
   recent.unshift(eventLine(e));display(e,recent,e.kind==="command"?e.observed||"UNKNOWN":e.state||state)
  }
 }
 if(!done)throw Error("Comparison interrupted. Check the command window.")
}
function fail(error){
 $("origin").textContent=local?"LOCAL LAB  /  CHECK CONNECTION":"RECORDING UNAVAILABLE";
 drawState(null,"UNKNOWN",new Date().toISOString());
 signalView(null,"UNKNOWN");
 message(error.message+". "+(local?"Check the command window and refresh.":"Reload this page."),true)
}
async function action(name){
 if(busy)return;
 busy=true;enable();
 try{
  const resp=await fetch(name,{method:"POST",headers:{"X-Lab":"22"},signal:AbortSignal.timeout(120000)});
  if(!resp.ok)throw Error("Check failed ("+resp.status+")");
  if(name==="compare")await compare(resp);else refresh(await resp.json())
 }catch(e){fail(e)}finally{busy=false;enable()}
}
async function init(){
 $("toggle").hidden=$("checks").hidden=!local;$("replay").hidden=local;
 $("intro").textContent=local?"Run all checks repeats the terminal tests. It cycles the simulated breaker 90 times and returns to baseline.":"Select a policy or press play. This page replays saved OpenPLC measurements without connecting to a controller.";
 $("feed").textContent=local?"Live activity":"Recorded events";
 $("panel").textContent=local?"Lab controls":"Explore the test";
 await examplesFromCSV();
 for(const [i,id] of ["normal","unexpected"].entries())$(id).onclick=()=>{
  const v=examples[i];$("example").textContent="Saved sample "+v[0]+" · "+(i?"corporate":"operator")+" · "+(v[7]||"Allowed operator write. No alert.")+" · offline only.";
  $("example").classList.toggle("warn",!!v[7])
 };
 if(local){
  refresh(await get("state"));
  for(const b of document.querySelectorAll("[data-do],[data-mode]"))b.onclick=()=>action(b.dataset.do||b.dataset.mode);
  $("run").onclick=()=>action("compare");
  setInterval(async()=>{
   if(document.hidden||busy||polling)return;
   polling=true;try{const data=await get("state");if(!busy)refresh(data)}catch(e){if(!busy)fail(e)}finally{polling=false}
  },4000)
 }else{
  $("origin").textContent="RECORDED LAB  /  READ ONLY";
  table(await get("summary.json"));timeline=await get("timeline.json");
  $("step").max=timeline.length-1;
  for(const btn of modeButtons)btn.onclick=()=>{pause();move(timeline.findIndex(e=>e.mode===btn.dataset.mode&&e.kind==="network"))};
  $("step").oninput=()=>{pause();move(Number($("step").value))};
  $("prev").onclick=()=>{pause();move(index-1)};$("next").onclick=()=>{pause();move(index+1)};
  $("run").onclick=play;move(0);pause();
  const note=$("passiveTest");
  try{
   const test=await get("detector.json");
   note.textContent="Separate recorded detector test ("+test.run+"): "+test.warnings+"/"+test.total+" authorized writes triggered the untrusted-source test rule. The normal rule raised "+test.actual+" alerts.";
  }catch{note.textContent="Separate detector recording unavailable."}
  note.hidden=false;
 }
}
init().catch(fail);
