const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('fileInput');
const chooseBtn = document.getElementById('chooseBtn');
const sampleBtn = document.getElementById('sampleBtn');
const resetBtn = document.getElementById('resetBtn');
const kPackets = document.getElementById('kPackets');
const kFlows = document.getElementById('kFlows');
const kBytes = document.getElementById('kBytes');
const kDuration = document.getElementById('kDuration');
const flowsTableBody = document.querySelector('#flowsTable tbody');

let timelineChart, protoChart;

dropzone.addEventListener('click',()=>fileInput.click());
chooseBtn.addEventListener('click',()=>fileInput.click());
fileInput.addEventListener('change', e => handleFile(e.target.files?.[0]));
dropzone.addEventListener('dragover', e => {e.preventDefault(); dropzone.style.borderColor="#5ac8fa";});
dropzone.addEventListener('dragleave', ()=> dropzone.style.borderColor="#2b3b4d");
dropzone.addEventListener('drop', e=>{
  e.preventDefault();
  dropzone.style.borderColor="#2b3b4d";
  const f = e.dataTransfer.files?.[0]; if (f) handleFile(f);
});
resetBtn.addEventListener('click', e => { e.preventDefault(); location.reload(); });

sampleBtn.addEventListener('click', async ()=>{
  // Tiny embedded sample (1s synthetic timeline)
  const packets = [];
  const t0 = Math.floor(Date.now()/1000)-2;
  for(let i=0;i<300;i++){
    const ts = t0 + Math.floor(i/50);
    const dir = i%2===0;
    packets.push({
      ts, len: dir?74:98, proto: dir?'TCP':'UDP',
      src: dir?'10.0.0.2':'192.168.1.5', sport: dir?52345:53,
      dst: dir?'93.184.216.34':'10.0.0.2', dport: dir?443:52345
    });
  }
  processPackets(packets);
});

async function handleFile(file){
  if(!file){return}
  dropzone.querySelector('h2').innerHTML = `Loaded: <code>${file.name}</code>`;
  const buf = await file.arrayBuffer();
  const packets = parsePcap(buf); // returns minimal packet records
  processPackets(packets);
}

/** Minimal PCAP (libpcap) parser for DLT=1 Ethernet + IPv4 header sniff */
function parsePcap(buffer){
  const dv = new DataView(buffer);
  if(dv.byteLength < 24) throw new Error("Not a PCAP");
  const magic = dv.getUint32(0, true);
  let little = true;
  if(magic === 0xa1b2c3d4){ little=false; }
  else if(magic === 0xd4c3b2a1){ little=true; }
  else { throw new Error("Unsupported PCAP magic"); }
  const get32 = (o)=> dv.getUint32(o, little);
  const get16 = (o)=> dv.getUint16(o, little);

  const snaplen = get32(16);
  const linktype = get32(20);
  if(linktype !== 1){ console.warn("Non-Ethernet linktype", linktype); }

  let off = 24;
  const packets=[];
  while(off + 16 <= dv.byteLength){
    const ts_sec  = get32(off+0);
    const ts_usec = get32(off+4);
    const incl_len= get32(off+8);
    const orig_len= get32(off+12);
    off += 16;
    if(off + incl_len > dv.byteLength) break;
    // Ethernet frame
    if(incl_len >= 14){
      const ethType = dv.getUint16(off+12, false); // network order
      if(ethType === 0x0800 && incl_len >= 14+20){ // IPv4
        const ipOff = off+14;
        const verIhl = dv.getUint8(ipOff);
        const ihl = (verIhl & 0x0f) * 4;
        const proto = dv.getUint8(ipOff+9);
        const src = [dv.getUint8(ipOff+12),dv.getUint8(ipOff+13),dv.getUint8(ipOff+14),dv.getUint8(ipOff+15)].join('.');
        const dst = [dv.getUint8(ipOff+16),dv.getUint8(ipOff+17),dv.getUint8(ipOff+18),dv.getUint8(ipOff+19)].join('.');
        let sport=null,dport=null, protoName='IP';
        if(proto===6 && incl_len >= 14+ihl+20){ // TCP
          const tOff = ipOff+ihl;
          sport = dv.getUint16(tOff,false);
          dport = dv.getUint16(tOff+2,false);
          protoName = 'TCP';
        } else if(proto===17 && incl_len >= 14+ihl+8){ // UDP
          const uOff = ipOff+ihl;
          sport = dv.getUint16(uOff,false);
          dport = dv.getUint16(uOff+2,false);
          protoName = 'UDP';
        } else if(proto===1){ protoName='ICMP'; }
        packets.push({
          ts: ts_sec, len: incl_len, proto: protoName,
          src, sport, dst, dport
        });
      }
    }
    off += incl_len;
  }
  return packets;
}

function processPackets(packets){
  if(!packets || !packets.length){ alert("No IPv4 packets found (DLT=1 only)."); return; }
  // KPIs
  const count = packets.length;
  const bytes = packets.reduce((a,p)=>a+p.len,0);
  const minT = Math.min(...packets.map(p=>p.ts));
  const maxT = Math.max(...packets.map(p=>p.ts));
  const duration = Math.max(1, maxT - minT + 1);

  // Timeline counts
  const bins = {};
  for(const p of packets){ const b = p.ts; bins[b] = (bins[b]||0)+1; }
  const labels = [];
  const values = [];
  for(let t=minT;t<=maxT;t++){ labels.push(new Date(t*1000).toLocaleTimeString()); values.push(bins[t]||0); }

  // Flows map
  const flows = new Map();
  for(const p of packets){
    const proto = p.proto || 'IP';
    const keyA = `${p.src}:${p.sport||''} -> ${p.dst}:${p.dport||''} (${proto})`;
    const keyB = `${p.dst}:${p.dport||''} -> ${p.src}:${p.sport||''} (${proto})`;
    const key = flows.has(keyA) ? keyA : (flows.has(keyB) ? keyB : keyA);
    const f = flows.get(key) || { key, proto, packets:0, bytes:0 };
    f.packets++; f.bytes += p.len;
    flows.set(key, f);
  }
  const topFlows = [...flows.values()].sort((a,b)=>b.packets-a.packets).slice(0,20);

  // Proto breakdown
  const protoCounts = packets.reduce((m,p)=>{ m[p.proto]=(m[p.proto]||0)+1; return m; },{});
  const protoLabels = Object.keys(protoCounts);
  const protoVals = Object.values(protoCounts);

  // Update UI
  kPackets.textContent = count.toLocaleString();
  kFlows.textContent = flows.size.toLocaleString();
  kBytes.textContent = bytes.toLocaleString();
  kDuration.textContent = `${duration}s`;

  flowsTableBody.innerHTML = topFlows.map((f,i)=>`
    <tr>
      <td>${i+1}</td>
      <td><code>${f.key}</code></td>
      <td>${f.proto}</td>
      <td>${f.packets}</td>
      <td>${f.bytes}</td>
    </tr>
  `).join('');

  // Charts
  timelineChart?.destroy();
  protoChart?.destroy();
  const tlCtx = document.getElementById('timelineChart').getContext('2d');
  timelineChart = new Chart(tlCtx, {
    type:'line',
    data:{ labels, datasets:[{ label:'Packets/sec', data:values, tension:.3, fill:true }] },
    options:{ responsive:true, plugins:{legend:{labels:{color:'#cbd5e1'}}}, scales:{x:{ticks:{color:'#94a3b8'}}, y:{ticks:{color:'#94a3b8'}}} }
  });
  const prCtx = document.getElementById('protoChart').getContext('2d');
  protoChart = new Chart(prCtx, {
    type:'doughnut',
    data:{ labels:protoLabels, datasets:[{ data:protoVals }] },
    options:{ responsive:true, plugins:{legend:{labels:{color:'#cbd5e1'}}} }
  });
}
