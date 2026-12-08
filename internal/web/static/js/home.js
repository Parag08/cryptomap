(() => {
const A = [
 {id:"payments.northwind.example:443", found:"X25519 key exchange", st:"vulnerable", ex:1, yrs:25, risk:91},
 {id:"vpn.northwind.example:443", found:"ECDHE P-256, TLS 1.2", st:"vulnerable", ex:.93, yrs:15, risk:84},
 {id:"kms/alias/ledger-signing", found:"RSA 2048 signing key", st:"vulnerable", ex:.35, yrs:20, risk:72},
 {id:"core-ledger/crypto/sign.go:88", found:"rsa.SignPKCS1v15", st:"vulnerable", ex:.22, yrs:21, risk:66},
 {id:"bastion.northwind.example:22", found:"curve25519-sha256 only", st:"vulnerable", ex:.88, yrs:5, risk:63},
 {id:"*.northwind.example", found:"ECDSA P-256 certificate", st:"vulnerable", ex:1, yrs:1, risk:48},
 {id:"s3://nw-archive-2019", found:"SSE-S3, AES-256", st:"safe", ex:.3, yrs:25, risk:14},
 {id:"api.northwind.example:443", found:"X25519MLKEM768 key exchange", st:"hybrid", ex:.72, yrs:10, risk:16},
 {id:"mobile-app/net/pin.kt:41", found:"AES-128-GCM", st:"weakened", ex:.6, yrs:8, risk:38},
 {id:"mail.northwind.example:25", found:"STARTTLS, ECDHE P-256", st:"vulnerable", ex:.9, yrs:8, risk:58},
 {id:"hsm-gw.vendor.example", found:"Proprietary TLS stack", st:"unknown", ex:.5, yrs:12, risk:44},
 {id:"rds/core-ledger", found:"TLS 1.2, RSA key transport", st:"vulnerable", ex:.12, yrs:17, risk:55},
];
const NAME={vulnerable:"Vulnerable",weakened:"Weakened",safe:"Safe",hybrid:"Hybrid",unknown:"Unknown"};
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;

// ---------- cubes ----------
const CELL=.2, CUBE=.17, NX=132, NZ=96, W=NX*CELL, D=NZ*CELL, HS=.034, SX=9, SZ=6.4;
const px = a => (a.ex-.5)*SX, pz = a => (.5-a.yrs/26)*SZ;
let seed=7; const rnd=()=>(seed=(seed*16807)%2147483647)/2147483647;
const HILLS=[]; for(let i=0;i<70;i++){const x=(rnd()-.5)*W*.95,z=(rnd()-.5)*D*.95; if(Math.abs(x)<SX*.62&&Math.abs(z)<SZ*.62)continue; HILLS.push([x,z,14+rnd()*42,1.5+rnd()*4]);}
const hAsset = (x,z) => { let h=0,s=0;
  for(const a of A){const d2=(x-px(a))**2+(z-pz(a))**2; h=Math.max(h,a.risk*Math.exp(-d2/1.5)); s+=a.risk*.22*Math.exp(-d2/5);}
  return [h,s]; };
const hHill = (x,z) => { let s=0; for(const [hx,hz,r,w] of HILLS){const d2=(x-hx)**2+(z-hz)**2; s+=r*Math.exp(-d2/w);} return s; };

const canvas=document.getElementById('relief');
let renderer;
try{ renderer=new THREE.WebGLRenderer({canvas,antialias:true,alpha:true}); }
catch(e){
  // No WebGL: the terrain is decoration. Show every page's content as plain text.
  document.querySelectorAll('.pg').forEach(e=>e.classList.add('on'));
  document.querySelectorAll('.seq .step').forEach(e=>e.classList.add('lit'));
  document.querySelector('.seq')?.style.setProperty('--k',4);
  return;
}
renderer.setPixelRatio(Math.min(devicePixelRatio,2)); renderer.setClearColor(0,0);
const scene=new THREE.Scene(), cam=new THREE.PerspectiveCamera(32,1,.1,200);
scene.add(new THREE.AmbientLight(0xffffff,.9));
const sun=new THREE.DirectionalLight(0xffffff,2.0); sun.position.set(-6,9,4); scene.add(sun);

const N=NX*NZ, box=new THREE.BoxGeometry(CUBE,1,CUBE); box.translate(0,.5,0);
const mesh=new THREE.InstancedMesh(box,new THREE.MeshLambertMaterial(),N); scene.add(mesh);
const F=()=>new Float32Array(N);
const X=F(),Z=F(),HA=F(),HF=F(),E=F(),rip=F(),lift=F(),hNow=F(),cr=F(),cg=F(),cb=F(),ownK=F();
const own=new Int16Array(N).fill(-1), mark=new Int8Array(N).fill(-1), seen=new Int8Array(N);
const deep=new THREE.Color(css('--deep')), lo=new THREE.Color('#06182A'), hi=new THREE.Color('#2467B4'),
      hot=new THREE.Color(css('--vulnerable')), glow=new THREE.Color('#BFE6FF'), dull=new THREE.Color('#12283C');
const ST=Object.keys(NAME), SC=ST.map(s=>new THREE.Color(css('--'+s))), SAFE=SC[2];
const q = r => Math.max(.03,Math.round(r*HS/CUBE)*CUBE);
for(let j=0,i=0;j<NZ;j++)for(let k=0;k<NX;k++,i++){
  const x=(k-NX/2+.5)*CELL, z=(j-NZ/2+.5)*CELL, [h,s]=hAsset(x,z);
  X[i]=x;Z[i]=z;
  HA[i]=q(Math.max(h,36*(1-Math.exp(-s/30))));
  HF[i]=q(Math.max(h,36*(1-Math.exp(-(s+hHill(x,z))/30))));
  E[i]=Math.min(1,Math.max(0,(Math.hypot(x/(W/2),z/(D/2))-.5)/.5));
  rip[i]=Math.hypot(x-2.5,z)*70+rnd()*220;
}
const idx=(x,z)=>Math.round(z/CELL+NZ/2-.5)*NX+Math.round(x/CELL+NX/2-.5);
A.forEach((a,n)=>{const c=idx(px(a),pz(a));
  for(let dj=-1;dj<=1;dj++)for(let dk=-1;dk<=1;dk++){const p=c+dj*NX+dk;own[p]=n;ownK[p]=(dj||dk)?.45:1;}});
// what phase 2 uncovers: more findings on the surrounding hills
HILLS.forEach(([x,z,r])=>{ if(r<26||Math.abs(x)>W/2-.6||Math.abs(z)>D/2-.6||x*Math.cos(-.6)-z*Math.sin(-.6)<-2)return; const c=idx(x,z), s=rnd()<.7?0:1+Math.floor(rnd()*4);
  for(let dj=-1;dj<=0;dj++)for(let dk=-1;dk<=0;dk++)mark[c+dj*NX+dk]=s;});

// ---------- pages ----------
// 0 start, 1 scan, 2 phase 1, 3 phase 2, 4 phase 3, 5 scan a domain
const pages=[...document.querySelectorAll('.pg')], dots=[...document.querySelectorAll('.dots a')];
const AZ=[-.5,-.15,-.5,-.85,-.35,-.5], RAD=[17.5,15.5,17,21.5,18,17.5];
let page=0, tChange=-1e9, sweep=-99;
function setPage(p){ if(p===page)return; page=p; tChange=performance.now();
  pages.forEach((e,i)=>e.classList.toggle('on',i===p)); dots.forEach((e,i)=>e.classList.toggle('on',i===p)); }
dots[0].classList.add('on');
addEventListener('scroll',()=>setPage(Math.max(0,Math.min(pages.length-1,Math.round(scrollY/innerHeight)))),{passive:true});

// ---------- pointer ----------
const ray=new THREE.Raycaster(), m=new THREE.Vector2();
let over=false, cx=0, cz=0, mx=0;
const tip=document.getElementById('tip');
const hCur=(x,z)=>{ if(Math.abs(x)>=W/2-CELL||Math.abs(z)>=D/2-CELL)return 0; return hNow[idx(x,z)]; };
addEventListener('pointermove',e=>{
  mx=e.clientX/innerWidth-.5;
  m.set(e.clientX/innerWidth*2-1,-(e.clientY/innerHeight)*2+1);ray.setFromCamera(m,cam);
  over=false; const o=ray.ray.origin, d=ray.ray.direction;
  if(d.y<0){ const tEnd=o.y/-d.y;
    for(let s=Math.max(0,(o.y-3.6)/-d.y);s<=tEnd+.1;s+=.1){ const x=o.x+d.x*s, z=o.z+d.z*s;
      if(o.y+d.y*s<=hCur(x,z)){cx=x;cz=z;over=Math.abs(x)<W/2&&Math.abs(z)<D/2;break;} } }
  over=over&&!e.target.closest('a,pre,h1,h2,p,.card');
  let best=-1,bd=.7; if(over&&page!==4)A.forEach((a,n)=>{const dd=Math.hypot(cx-px(a),cz-pz(a));if(dd<bd){bd=dd;best=n;}});
  if(best>=0){const a=A[best];tip.innerHTML=`<b>${a.id}</b><i class="st-${a.st}"></i>${NAME[a.st]}, risk ${a.risk}. ${a.found}.`;
    tip.style.display='block';tip.style.left=Math.min(e.clientX+16,innerWidth-300)+'px';tip.style.top=(e.clientY+16)+'px';}
  else tip.style.display='none';
},{passive:true});
document.addEventListener('pointerleave',()=>{over=false;tip.style.display='none';});

// the four steps light up one after another while that page is showing
const seq=document.querySelector('.seq'), steps=[...seq.querySelectorAll('.step')];
function stepTo(k){seq.style.setProperty('--k',k);steps.forEach((e,i)=>e.classList.toggle('lit',i<k));}
stepTo(still?4:0);
// ---------- frame ----------
const M=new THREE.Matrix4(), col=new THREE.Color();
let azNow=AZ[0], rNow=RAD[0], t0=null, tPrev=0, sweepPrev=-99;
function camera(){const w=canvas.clientWidth,h=canvas.clientHeight,pr=renderer.getPixelRatio();
  if(canvas.width!==Math.round(w*pr)||canvas.height!==Math.round(h*pr))renderer.setSize(w,h,false);
  const narrow=w/h<1.1; cam.aspect=w/h;cam.fov=narrow?46:32;cam.updateProjectionMatrix();
  const Rr=rNow*(narrow?1.37:1);
  cam.position.set(Math.sin(azNow)*Rr,Rr*.5,Math.cos(azNow)*Rr);cam.lookAt(0,0,0);
  if(narrow)cam.setViewOffset(w,h,0,-h*.36,w,h);else cam.setViewOffset(w,h,-w*.2,-h*.04,w,h);
  canvas.style.opacity=page>0&&page<5?(narrow?.3:.55):1;}
function loop(t){ requestAnimationFrame(loop); if(document.hidden)return; t0??=t;
  if(!still)stepTo(page===1?Math.min(4,1+Math.floor((t-tChange-500)/1500)):0);
  const dt=Math.min(t-(tPrev||t),100); tPrev=t; const e=r=>still?1:1-Math.exp(-dt*r);
  const sinceLoad=t-t0, since=t-tChange, k=e(.006), kc=e(.008), kcam=e(.003), kup=e(.015), kdn=e(.0045);
  azNow+=(AZ[page]+(still?0:mx*.18)-azNow)*kcam; rNow+=(RAD[page]-rNow)*kcam;
  // the scan line crosses the field every 5 s while on the scan page
  sweepPrev=sweep; if(page===1&&!still){const ph=(since%6000)/4200; sweep=-9+ph*20; if(sweep<sweepPrev){seen.fill(0);sweepPrev=sweep;}} else sweep=99;
  for(let i=0;i<N;i++){
    const wait=page===0&&tChange<0?rip[i]:rip[i]*.55;
    const started=still||(tChange<0?sinceLoad:since)>wait;
    const p=started?page:-1;
    let want=0; if(over){const d2=(X[i]-cx)**2+(Z[i]-cz)**2; if(d2<9)want=Math.exp(-d2/1.1);}
    lift[i]+=(want-lift[i])*(want>lift[i]?kup:kdn);
    if(p>=0){
      let T=(p===1||p===2)?HA[i]:HF[i]; if(p===4)T=Math.max(.03,Math.round(T*.28/CUBE)*CUBE);
      let band=0; if(p===1&&!still){ if(X[i]<sweep){ if(!seen[i]||X[i]>sweep-.5)band=1; seen[i]=1; } else T=.03; }
      hNow[i]+=(T-hNow[i])*(band?kup:k);
      const r=hNow[i]/HS; col.copy(lo).lerp(hi,Math.min(1,r/70));
      const fixed=p===4, hidden=p===1&&!still&&!seen[i];
      if(!fixed&&r>60)col.lerp(hot,Math.min(1,(r-60)/60));
      if(own[i]>=0)col.lerp(fixed?SAFE:SC[ST.indexOf(A[own[i]].st)],ownK[i]);
      else if(mark[i]>=0&&(p===3||p===4))col.lerp(fixed?SAFE:SC[mark[i]],.85);
      if(hidden)col.copy(lo);
      if(band){cr[i]=glow.r;cg[i]=glow.g;cb[i]=glow.b;}
      col.lerp(glow,lift[i]*.6).lerp(deep,E[i]*E[i]*(3-2*E[i]));
      cr[i]+=(col.r-cr[i])*kc;cg[i]+=(col.g-cg[i])*kc;cb[i]+=(col.b-cb[i])*kc;
    }
    M.makeScale(1,Math.max(hNow[i]+lift[i]*.9,.02),1);M.setPosition(X[i],0,Z[i]);mesh.setMatrixAt(i,M);
    mesh.setColorAt(i,col.setRGB(cr[i],cg[i],cb[i]));
  }
  mesh.instanceMatrix.needsUpdate=true;mesh.instanceColor.needsUpdate=true;
  camera();renderer.render(scene,cam);
}
for(let i=0;i<N;i++){cr[i]=deep.r;cg[i]=deep.g;cb[i]=deep.b;}
setPage(Math.round(scrollY/innerHeight));
requestAnimationFrame(loop);
})();
