import BenchScenarios
import Foundation

/// Share only aggregate counts and timings. No addresses, payloads or file names.
struct CaptureReport: Encodable {
  struct Bucket: Encodable {
    var packets = 0
    var bytes = 0
  }
  let packets: Int
  let bytes: Int
  let durationMS: Double
  let layers: [String: Int]
  let buckets: [Bucket]
  let latencyMS: [String: [Double]]

  init(_ selection: PacketList) {
    packets = selection.entries.count
    layers = selection.layers
    let times = selection.entries.map { $0.record.info.timestampNanoseconds }
    let start = times.min() ?? 0
    let span = UInt64(bitPattern: (times.max() ?? start) &- start)
    durationMS = Double(span) / 1e6
    var bins = Array(repeating: Bucket(), count: span == 0 ? 1 : 60)
    var total = 0
    for entry in selection.entries {
      let delta = UInt64(bitPattern: entry.record.info.timestampNanoseconds &- start)
      let slot = min(bins.count - 1, Int(Double(delta) / Double(max(1, span)) * Double(bins.count)))
      bins[slot].packets += 1
      bins[slot].bytes += entry.record.data.count
      total += entry.record.data.count
    }
    bytes = total
    buckets = bins
    latencyMS = Dictionary(grouping: selection.exchanges, by: \.kind).mapValues {
      $0.map { Double($0.nanoseconds) / 1e6 }.sorted()
    }
  }

  func html() throws -> String {
    let json = try jsonString(self).replacingOccurrences(of: "<", with: "\\u003c")
    return #"""
      <!doctype html><html lang="en"><meta charset="utf-8">
      <meta name="viewport" content="width=device-width,initial-scale=1">
      <title>SwiftPacketBench capture report</title>
      <style>
      body{max-width:920px;margin:auto;padding:4vw;color:#173046;background:#f3f6f8;font:16px system-ui;font-variant-numeric:tabular-nums}
      h1{font-size:2rem;margin-bottom:10px}h2{font-size:1.1rem;margin:0 0 16px}
      section{background:white;padding:24px;border:1px solid #dbe3e8;border-radius:12px;margin:20px 0}
      select{float:right;font:inherit;color:inherit}small{color:#416278}
      #bars{display:flex;align-items:end;height:180px;gap:2px;border-bottom:1px solid #adc0cc;margin-bottom:10px}
      #bars button{background:#147977;border:0;min-width:0;flex:1;padding:0}
      #bars button:hover,#bars button:focus{background:#ed9236}
      .row{display:grid;grid-template-columns:30% 1fr 15%;gap:8px;margin:8px 0;align-items:center}
      .row b{height:10px;background:#32699d;border-radius:2px}.row span:last-child{text-align:right}
      </style>
      <small>SWIFTPACKETBENCH / OFFLINE CAPTURE</small>
      <h1>Traffic overview</h1><div id="summary"></div>
      <section><select id="metric" aria-label="Traffic measure"><option>packets</option><option>bytes</option></select>
      <h2>Traffic over capture time</h2><div id="bars"></div><small id="detail"></small></section>
      <section><select id="kind" aria-label="Exchange kind"></select><h2>Response times</h2><div id="stats"></div></section>
      <section><h2>Packets containing each layer</h2><div id="layers"></div></section>
      <script>
      const data=\#(json);
      const el=id=>document.getElementById(id), fmt=n=>n.toLocaleString('en-US');
      el('summary').textContent=fmt(data.packets)+' packets · '+fmt(data.bytes)+' bytes · '+fmt(data.durationMS)+' ms';
      function plot(){
        const key=el('metric').value, values=data.buckets.map(b=>b[key]), max=Math.max(1,...values);
        el('bars').replaceChildren();
        el('detail').textContent='Hover or focus a bar for its time range and count.';
        values.forEach((v,i)=>{
          const bar=document.createElement('button'), ms=data.durationMS/values.length;
          bar.style.height=(v?Math.max(1,100*v/max):0)+'%';
          bar.title=fmt(i*ms)+'–'+fmt((i+1)*ms)+' ms · '+fmt(v)+' '+key;
          bar.setAttribute('aria-label',bar.title);
          bar.onfocus=bar.onmouseenter=()=>el('detail').textContent=bar.title;
          el('bars').append(bar);
        });
      }
      el('metric').onchange=plot;plot();
      const kind=el('kind');
      for(const k of Object.keys(data.latencyMS))kind.add(new Option(k,k));
      kind.hidden=!kind.options.length;
      kind.onchange=()=>{
        const a=data.latencyMS[kind.value]||[], p=q=>fmt(a[Math.ceil(q*a.length)-1]);
        el('stats').textContent=a.length?fmt(a.length)+' pairs · p50 '+p(.5)+' ms · p95 '+p(.95)+' ms · max '+p(1)+' ms':'No matching exchanges';
      };kind.onchange();
      for(const [name,n] of Object.entries(data.layers).sort((a,b)=>b[1]-a[1])){
        const row=document.createElement('div');row.className='row';
        const bar=document.createElement('b');bar.style.width=100*n/data.packets+'%';
        const label=document.createElement('span'),value=document.createElement('span');
        label.textContent=name;value.textContent=fmt(n);row.append(label,bar,value);el('layers').append(row);
      }
      </script></html>
      """#
  }
}
