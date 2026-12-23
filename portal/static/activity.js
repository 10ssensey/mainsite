const token=document.currentScript.dataset.csrf;
let lastInteraction=Date.now();
for(const event of ['pointerdown','keydown','touchstart','scroll']) document.addEventListener(event,()=>{lastInteraction=Date.now()},{passive:true});
setInterval(()=>{if(document.visibilityState==='visible' && Date.now()-lastInteraction<300000){fetch('/activity',{method:'POST',body:new URLSearchParams({csrf_token:token}),credentials:'same-origin'}).catch(()=>{});}},30000);
