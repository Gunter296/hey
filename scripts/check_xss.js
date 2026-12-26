const {spawn}=require('child_process');
const http=require('http');const net=require('net');
const {chromium}=require('playwright');
const PORT=18844, TOK='xss-test-token';
const srv=spawn('python3',['webapp/server.py','--host','127.0.0.1','--port',String(PORT)],
  {env:{...process.env,AT_CONSOLE_TOKEN:TOK},stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function reqUA(ua){return new Promise(res=>{const r=http.get({host:'127.0.0.1',port:PORT,path:'/',headers:{'User-Agent':ua}},x=>{x.resume();x.on('end',res);});r.on('error',res);});}
function rawPath(p){return new Promise(res=>{const s=net.connect(PORT,'127.0.0.1',()=>{s.write(`GET ${p} HTTP/1.1\r\nHost: x\r\nUser-Agent: rawpath-probe\r\nConnection: close\r\n\r\n`);});s.on('data',()=>{});s.on('close',res);s.on('error',res);});}
(async()=>{
  for(let i=0;i<40;i++){try{await reqUA('warmup');break;}catch(e){await sleep(150);}}
  // malicious User-Agent (the reported vector) and a raw malicious path
  await reqUA('ZZ<img src=x onerror="window.__xss_ua=1">');
  await rawPath('/<img src=x onerror=window.__xss_path=1>');
  await sleep(300);
  const b=await chromium.launch({args:['--no-sandbox','--headless']});
  const p=await b.newPage();
  p.on('dialog',d=>{console.log('ALERT_FIRED');d.dismiss();});
  await p.goto(`http://127.0.0.1:${PORT}/_at/?token=${TOK}`,{waitUntil:'networkidle'});
  await sleep(2500);
  const row=await p.$('tr.sess'); if(row){await row.click();await sleep(800);}
  const out=await p.evaluate(()=>({
    xss_ua: window.__xss_ua||0,
    xss_path: window.__xss_path||0,
    injected_imgs: document.querySelectorAll('#sessions img,#detail img').length,
    ua_text_escaped: (document.querySelector('#sessions')||{}).textContent?.includes('<img')||false,
  }));
  console.log(JSON.stringify(out,null,2));
  await b.close(); srv.kill();
  const safe = out.xss_ua===0 && out.xss_path===0 && out.injected_imgs===0;
  console.log(safe?'XSS_BLOCKED_OK':'XSS_VULNERABLE');
  process.exit(safe?0:1);
})().catch(e=>{console.error(e);srv.kill();process.exit(2);});
