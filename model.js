"use strict";
// This independent teaching model has no network client or access to the lab.
const $=id=>document.getElementById(id);
const models=[{guard:false,title:"No permission check"},{guard:true,title:"Only the operator can switch"}];
const log=[];
if(location.protocol==="file:")$("back").href="../START HERE.html";
function apply(model,who,wanted){
 const before=model.position;
 const allowed=!model.guard||who==="Operator";
 if(allowed)model.position=wanted;
 return {before,after:model.position,allowed,changed:before!==model.position}
}
function draw(m,explanation,style){
 const panel=m.panel, closed=m.position==="CLOSED";
 panel.querySelector("strong").textContent=m.position;
 panel.querySelector(".status span").textContent=closed?"Connected to grid":"Isolated from grid";
 panel.querySelector(".blade").setAttribute("d",closed?"M204 54H256":"M204 54L251 21");
 const box=panel.querySelector(".result");
 box.className="result "+style;box.textContent=explanation
}
function table(){
 $("export").disabled=!log.length;
 if(!log.length){$("trace").textContent="Try Office requests CLOSE first. Watch the two switch positions above.";return}
 const t=document.createElement("table");
 function row(items,head=false){
  const r=t.insertRow();
  for(const a of items){const el=document.createElement(head?"th":"td");el.textContent=a;r.append(el)}
 }
 row(["Step","Sender","Request","Before protection","After protection"],true);
 for(const e of log.slice(-5).reverse())row([e.step,e.who,e.request,...e.results.map(r=>r.before+" → "+r.after+(!r.allowed?" (blocked)":""))]);
 $("trace").replaceChildren(t)
}
function reset(){
 log.length=0;
 for(const m of models){m.position="OPEN";draw(m,"Ready. No request received.","")}
 table()
}
function send(who,request){
 const results=models.map(m=>{
  const outcome=apply(m,who,request);
  const change=outcome.changed?outcome.before+" → "+outcome.after:"stayed "+outcome.after;
  if(!outcome.allowed)draw(m,"Blocked. The office has no permission. The breaker "+change+".","good");
  else if(who==="Office")draw(m,"Alert. The office request was accepted. "+change+".","bad");
  else draw(m,"Operator accepted. "+change+". No alert.","good");
  return outcome
 });
 log.push({step:log.length+1,who,request,results});table()
}
for(const [i,m] of models.entries()){
 m.panel=$("panel").content.firstElementChild.cloneNode(true);
 m.panel.querySelector(".eyebrow").textContent=i?"AFTER PROTECTION":"BEFORE PROTECTION";
 m.panel.querySelector("h2").textContent=m.title;
 $("pair").append(m.panel)
}
$("office").onclick=()=>send("Office","CLOSED");
$("open").onclick=()=>send("Operator","OPEN");
$("close").onclick=()=>send("Operator","CLOSED");
$("reset").onclick=reset;
$("export").onclick=()=>{
 const data={type:"Offline browser model only",events:log};
 const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
 a.download="breaker-model.json";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000)
};
reset();

document.querySelectorAll("#commands button").forEach(button=>button.disabled=false);
