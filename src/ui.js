'use strict';
const smoke=__SMOKE__, $=s=>document.querySelector(s), article=$('article');
const pages=['运行概览','联网历史','应用管理','自启管理','联网规则','更新管理','安全与推荐','Agent 接入','操作记录','设置中心'];
const descriptions=[
 '查看本机应用的网络活动与记录质量。数据仅保存在当前电脑。',
 '按应用、网络范围和协议汇总。时间分桶使用 UTC，最近 7 天保留小时明细。',
 '检查曾联网的程序和独立更新进程。不同安装路径分别统计。',
 '查看登记入口和自动服务。登记不代表实际运行，操作前请保留远程访问和安全服务。',
 '新软件默认只观察。Windows 高级防火墙可按程序路径限制直接出站。',
 '分别查看功能更新和质量更新的到期时间。读取状态不会发起在线检查。',
 '按需检查系统防护状态，核对 Windows 推荐和通知偏好。',
 '使用本机标准输入输出连接。没有常驻 HTTP 端口，客户端关闭后 MCP 进程退出。',
 '查看最近 100 条本机操作。只有当前配置版本允许恢复，已清理的历史无法恢复。',
 '管理静默记录、保留期限、后台运行与本地存储。'
];
const icons=['M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z','M2 12h5l3-8 5 16 3-8h4','M3 4h18v16H3zM3 10h18M9 10v10','M12 2v10M6 5a9 9 0 1 0 12 0','M3 12h18M12 3a9 9 0 1 0 .1 0M12 3q-8 9 0 18 8-9 0-18','M4 10a8 8 0 1 1 1 7M4 4v6h6','M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6','M4 6h16v13H4zM12 6V2M9 11v3M15 11v3M2 10v5M22 10v5','M4 9a9 9 0 1 1 0 7M4 4v5h5M12 7v6l4 2','M3 6h18M3 12h18M3 18h18M7 4v4M15 10v4M10 16v4'];
const names={agent_limit:'Agent 访问上限（天）',retention:'保留天数',enabled:'静默记录',background:'关闭窗口后继续记录',pause_goal:'长期暂停意向',interval:'写入间隔（秒）',pair:'创建授权 · 天数',revoke:'撤销授权',reject:'拒绝提案'};
const routes={external:'外部地址',lan:'局域网',loopback:'本机回环',unknown:'未知范围'};
const modes={tcp_sample:'TCP 采样',etw:'ETW 收发量',unavailable:'无法采集'};
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const date=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'未读取到';
function bytes(n){let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+['B','KiB','MiB','GiB','TiB'][i]}
function btn(label,action,primary=false){return '<button data-act="'+esc(action)+'" class="'+(primary?'primary':'')+'">'+esc(label)+'</button>'}
const hint=(s,good=false)=>'<div class="hint '+(good?'good':'')+'">'+esc(s)+'</div>';
const empty=s=>'<p class="empty">'+esc(s)+'</p>';
const row=(a,b,c)=>'<div class="row"><div><h3>'+esc(a)+'</h3><p>'+esc(b)+'</p></div>'+c+'</div>';
const section=(a,b,c='')=>'<section><div class="line"><h2>'+esc(a)+'</h2><div class="grow"></div>'+c+'</div>'+b+'</section>';
const metric=(a,b,c,color='')=>'<div class="metric"><p>'+esc(a)+'</p><b class="'+color+'">'+esc(b)+'</b><small>'+esc(c)+'</small></div>';
const table=(headers,rows)=>rows.length?'<div class="table"><table><thead><tr>'+headers.map(x=>'<th>'+esc(x)+'</th>').join('')+'</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map(v=>'<td>'+v+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>':empty('当前范围暂无记录');
const badge=s=>'<span class="badge">'+esc(s)+'</span>';
let sequence=0, jobs=new Map(), page=0, epoch=0, days=7, offset=0, data, config, stats, raw=[], timer;
function call(op,params={}){
 return new Promise((resolve,reject)=>{
 const n=++sequence;
 const timeout=setTimeout(()=>{jobs.delete(n);reject(Error('读取超时，请稍后刷新'))},20000);
 jobs.set(n,{resolve,reject,timeout});
 window.ipc.postMessage(JSON.stringify({n,op,...params}));
 })
}
window.reply=r=>{const h=jobs.get(r.n);if(!h)return;jobs.delete(r.n);clearTimeout(h.timeout);r.ok?h.resolve(r.data):h.reject(Error(r.error))};
function toast(s){clearTimeout(timer);$('#toast').hidden=false;$('#toast').textContent=s;timer=setTimeout(()=>$('#toast').hidden=true,4500)}
const modal=$('dialog');
function ask(title,body,run,code=''){
 $('#title').textContent=title;$('#detail').textContent=body;
 $('textarea').hidden=!code;$('textarea').value=code;
 $('#cancel').hidden=!run;$('#apply').textContent=run?'确认':'关闭';
 $('#apply').onclick=()=>{modal.close();if(run)Promise.resolve().then(run).catch(fail)};
 modal.showModal()
}
modal.onclose=()=>{$('textarea').value='';$('#apply').onclick=null};
$('#cancel').onclick=()=>modal.close();
function fail(e){toast(e.message||String(e));if(smoke)window.ipc.postMessage(JSON.stringify({op:'result',ok:false,error:String(e)}))}
function navigation(){
 $('nav').innerHTML=pages.map((x,i)=>({0:'监测',3:'策略与防护',7:'系统'}[i]?'<small>'+({0:'监测',3:'策略与防护',7:'系统'})[i]+'</small>':'')+
 '<button data-act="go:'+i+'" class="'+(page===i?'active':'')+'"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="'+icons[i]+'"/></svg>'+x+(i===7&&data?.access.pending.length?' · '+data.access.pending.length:'')+'</button>').join('');
 $('#crumb').textContent=pages[page];$('#status').textContent=!config?.enabled?'记录已暂停':live()?'静默记录中':'等待采集';
}
function live(){return stats?.[0]&&stats[0].source!=='unavailable'&&data.health.utc-stats[0].last<=config.interval+8}
function picker(){
 const choices=[...new Set([1,7,30,90,180,config.retention])].filter(i=>i<=config.retention).sort((a,b)=>a-b);
 return '<select id="period" aria-label="统计范围">'+choices.map(i=>'<option value="'+i+'" '+(i===days?'selected':'')+'>'+(i===1?'今天（UTC）':'近 '+i+' 天')+'</option>').join('')+'</select>'
}
function navPages(r){return '<div class="line end">'+(offset?btn('上一页','prev'):'')+badge('第 '+(1+offset)+' 页')+(r.more?btn('下一页','next'):'')+'</div>'}
function list(rows,series=false){
 const max=Math.max(1,...rows.map(r=>r.tx+r.rx));
 return table([series?'时段（UTC）':'应用','范围','协议','接收 ↓','发送 ↑','TCP 建连','采样次数'],rows.map(r=>[
 series?new Date(r.utc*1000).toISOString().slice(0,r.period===3600?13:10).replace('T',' '):btn(r.app,'app:'+r.id)+'<div class="bar"><i style="width:'+r.rx*100/max+'%"></i><em style="width:'+r.tx*100/max+'%"></em></div>',
 esc(routes[r.route]),esc(r.protocol.toUpperCase()),r.rx||r.tx||r.opens?bytes(r.rx):'—',r.rx||r.tx||r.opens?bytes(r.tx):'—',r.opens||'—',r.samples||'—'
 ]))
}
async function render(which=page){
 const id=++epoch;
 if(which!==page){offset=0;$('main').scrollTop=0}
 page=which;
 const state=await call('state');if(epoch!==id)return;
 data=state;config=data.config;stats=data.health.stats;days=Math.min(days,config.retention);navigation();
 let html='<h1>'+pages[page]+'</h1><p class="lead">'+descriptions[page]+'</p>';
 if(page<=2){
 const r=await call('usage',{days,page:page===0?0:offset});if(epoch!==id)return;
 raw=r.rows;
 const controls='<div class="line">'+(page?'<input id="search" placeholder="筛选本页程序" aria-label="筛选本页程序">':'')+picker()+'</div>';
 if(page===0){
 const latest=stats[0],source=modes[latest?.source]||'等待数据';
 html+='<div class="grid">'+metric('采集方式',source,latest?date(latest.last):'尚未写入',live()?'green':'')+metric('记录保留',config.retention+' 天','每 '+config.interval+' 秒写入一次','blue')+metric('历史库占用',bytes(state.size),'含尚未合并的日志')+'</div>';
 html+=hint(!config.enabled?'采集已暂停。历史数据仍可查询。':!live()?'未收到最近的有效记录。检查目录权限或重试采集。':latest.source==='etw'?'ETW 为进程收发估计量。回环可能是代理入口，避免与外部流量相加。':'当前只统计已建立的 TCP 连接快照。无法据此换算字节、连接次数，也可能漏掉短连接。',config.enabled&&live()&&latest.source==='etw');
 html+=section('应用活动',list(raw.slice(0,7))+'<div class="line end">'+btn('全部历史 →','go:1')+'</div>',controls);
 html+=section('记录状态',row('静默模式','不会自动阻断新应用，也不会弹窗。',btn(config.enabled?'暂停记录':'恢复记录','toggle:enabled',true))+row('Agent 提案','操作前需本机确认。',btn(state.access.pending.length+' 项待处理','go:7'))+(!live()&&config.enabled?btn('重试采集','retry'):''));
 }else{
 html+=section(page===1?'按网络范围汇总':'按程序查看', '<div id="results">'+list(raw)+'</div>'+navPages(r),controls);
 html+=hint('点击应用查看完整路径和分时明细。外部地址可能来自代理出口，回环包含本地通信。未观测到的数值显示为横线。');
 if(page===1)html+=section('采集覆盖',table(['来源','首次写入','最近写入','写入批次','已知丢失'],stats.map(s=>[modes[s.source],date(s.first),date(s.last),s.batches,s.lost]))+'<p>上表覆盖整个保留期，批次间可能存在关机或休眠空档。</p>');
 }
 }else if(page===3){
 const s=await call('startup');if(epoch!==id)return;
 raw=s.rows;
 html+=section('已登记 '+raw.length+' 项','<div id="results">'+startupRows(raw)+'</div>','<input id="search" placeholder="筛选名称或类型">'+btn('打开启动应用','open:startup'));
 html+=hint('当前读取 Run、RunOnce、启动目录与自动服务。未覆盖计划任务及所有打包应用。无法读取的项可能缺失。');
 }else if(page===4){
 html+=section('程序出站管理',row('未知程序 · 观察','包含以后安装的软件。记录器运行期间按进程识别。',badge('静默'))+row('直接联网限制','选择程序，按完整路径创建 Windows 出站规则。',btn('选择应用','go:2'))+row('Windows 高级防火墙','在系统中创建、停用或删除规则。',btn('打开防火墙','open:firewall',true)));
 html+=hint('预览版没有自动拦截和首次询问。原路径规则无法保证覆盖升级后的新路径、其他更新程序、代理转发或共享服务。');
 html+=section('核查顺序',row('1　确认进程','先核对主程序、Update 或 Updater 路径与厂商。不要限制远控、系统服务或代理。','')+row('2　建立出站规则','在高级防火墙选择出站规则 → 新建规则 → 程序 → 完整路径 → 阻止连接，核对适用网络。','')+row('3　核验与恢复','重新打开应用，验证联网和本地功能。发生异常时停用刚新建的规则。',''));
 }else if(page===5){
 const u=await call('updates');
 const label={paused:'显示暂停',unknown:'待核实',resumed:'已恢复',expired:'已到期'}[u.state];
 html+=section('Windows 更新',row('注册表诊断', '诊断值可能滞后，请以系统设置为准。',badge(label))+row('功能更新',date(u.feature),'')+row('质量更新',date(u.quality),'')+row('长期暂停意向',config.pause_goal?'已记录目标，仅提示人工复核。':'未设置长期目标。',btn(config.pause_goal?'清除目标':'记录目标','toggle:pause_goal'))+row('建议复核',u.policy_key_present?'检测到策略项，请先核对组织管理状态。':u.review_date|| (u.suggested_date?'请在系统设置中选择不晚于 '+u.suggested_date+' 的日期。':'请核对系统日历。'),btn('打开 Windows 更新','open:updates',true)));
 html+=hint('Windows 单次暂停最长 35 天。此版本没有无人值守续期能力，记录目标不会暂停或恢复更新，也不保证停止检查。暂停质量更新会推迟安全修复。');
 html+=section('其他更新',row('独立更新进程','按程序核对第三方更新器。Microsoft Store 和 Defender 安全情报保持原状。',btn('查看程序','go:2')));
 }else if(page===6){
 const prefs=await call('promotions');
 html+=section('Windows 安全中心','<div id="security">'+row('Defender 与防火墙','仅在点击检查时读取状态。',btn('检查状态','check',true))+'</div>',btn('打开安全中心','open:security'));
 html+=section('广告与推荐偏好',prefs.map(x=>row(x.name,'当前用户配置，未设置时由系统决定。',badge(({0:'已配置关闭',1:'已配置开启'})[x.configured]||'未设置或不可读'))).join('')+'<div class="line">'+btn('隐私设置','open:ads')+btn('开始菜单','open:start')+btn('通知管理','open:notifications')+'</div>');

 }else if(page===7){
 const a=state.access,g=a.grant;
 html+=section('访问限制',row('历史查询上限','同时受配对天数与保留时长限制。Agent 只能建议收紧上限。','<input type="number" min="1" max="180" id="cap" value="'+config.agent_limit+'"> 天 '+btn('保存','cap')));
 html+=section('本机 MCP · stdio',row(g?'已配对':'未开启',g?('可查 '+Math.min(g.days,config.agent_limit,config.retention)+' 天 · '+(g.plan?'允许提案':'只读')+' · 到期 '+date(g.until)):'一次仅授权一个客户端，30 天后过期。',g?btn('撤销授权','revoke'):'')+'<div class="line"><label>可查询天数<input type="number" id="scope" min="1" max="180" value="'+Math.min(7,config.retention)+'"></label><label><input type="checkbox" id="plan">允许提交提案</label><div class="grow"></div>'+btn(g?'替换配对':'生成客户端配置','pair',true)+'</div>');
 html+=hint('只向信任的客户端提供配置。客户端可能把脱敏汇总传给云端模型。配对密钥仅显示一次，请勿上传或分享。');
 html+=section('等待本机确认',a.pending.length?a.pending.map(p=>row(names[p.key]+'　'+config[p.key]+' → '+p.value,'截止 '+date(p.until),btn('拒绝','reject:'+p.id)+btn('复核','approve:'+p.id,true))).join(''):empty('没有待处理的提案'));
 }else if(page===8){
 const history=await call('audit');
 html+=section('变更历史',table(['时间','来源','项目','原值','新值',''],history.map(r=>[date(r.utc),r.actor==='local'?'本机':'Agent + 本机',esc(names[r.key]||r.key),r.before??'—',r.after??'—',r.revision===config.revision?btn('恢复','undo:'+r.key+':'+r.before):''])));
 }else{
 html+=section('静默记录',row('联网记录','暂停后不再写入新的网络活动。',btn(config.enabled?'暂停记录':'恢复记录','toggle:enabled'))+
 row('关闭窗口后继续记录','仅在本次登录期间有效。再次打开窗口可以停止记录。',btn(config.background?'已开启 · 关闭':'开启','toggle:background'))+
 row('保留时间','1–730 天，缩短后将立即删除过期记录。','<input type="number" id="days" min="1" max="730" value="'+config.retention+'"> 天 '+btn('保存','save'))+
 row('写入间隔','更短的间隔会增加写盘次数。','<select id="interval">'+[10,30,60,120].map(n=>'<option '+(config.interval===n?'selected':'')+' value="'+n+'">'+n+' 秒</option>').join('')+'</select>'));
 html+=section('存储与隐私',row('数据目录',state.folder,badge(bytes(state.size)))+row('网络元数据','本地存储程序路径和汇总。不会写入数据包内容、域名、远端 IP 或命令行。','')+row('客户端授权','控制 Agent 可查询的天数，并复核提案。',btn('管理授权','go:7')));
 }
 if(epoch!==id)return;
 article.innerHTML=html;
 if($('#period'))$('#period').onchange=e=>{days=Number(e.target.value);offset=0;render().catch(fail)};
 if($('#interval'))$('#interval').onchange=e=>{const i=Number(e.target.value);e.target.value=config.interval;change('interval',i)};
 if($('#search'))$('#search').oninput=e=>{
 const subset=raw.filter(r=>[r.app,r.path,r.name,r.kind].join(' ').toLowerCase().includes(e.target.value.toLowerCase()));
 $('#results').innerHTML=page===3?startupRows(subset):list(subset)
 }
}
function startupRows(rows){return table(['名称','来源','范围'],rows.map(r=>[esc(r.name),esc(r.kind),esc(r.scope)]))}
function change(key,value,plan=null){
 const revision=config.revision;
 let detail=names[key]+'　'+config[key]+' → '+value;
 if(key==='agent_limit'){
 if(!Number.isInteger(value)||value<1||value>180)throw Error('请输入 1–180 之间的整数');
 if(value>config.agent_limit)detail+='\n\n已配对的客户端可能看到更早的历史记录。'
 }
 if(key==='retention'){
 if(!Number.isInteger(value)||value<1||value>730)throw Error('请输入 1 至 730 之间的整数');
 if(value<config.retention)detail+='\n\n过期记录将立即删除，无法恢复。'
 }
 if(key==='pause_goal')detail+='\n\n仅记录或清除意向。实际暂停与恢复都需要在 Windows 设置操作。';
 if(key==='background')detail+='\n\n关闭窗口后可继续采集。此操作不会添加开机自启。';
 if(key==='enabled')detail+='\n\n停止采集会留下历史空档，已收集的记录仍保留。';
 if(config[key]===value&&!plan){toast('配置未变化');return}
 ask(plan?'确认 Agent 提案':'确认设置变更',detail,async()=>{
 if(plan)await call('decide',{id:plan.id,approve:true});else await call('change',{revision,change:{key,value}});
 await render();toast('配置已保存')
 })
}
async function action(s){
 const [act,arg,v]=s.split(':'),i=Number(arg);
 if(act==='go')return render(i);
 if(act==='open')return call('open',{panel:arg});
 if(act==='toggle')return change(arg,1-config[arg]);
 if(act==='save')return change('retention',Number($('#days').value));
 if(act==='cap')return change('agent_limit',Number($('#cap').value));
 if(act==='undo')return change(arg,Number(v));
 if(act==='next'||act==='prev'){offset+=act==='next'?1:-1;return render()}
 if(act==='app'){
 const r=raw.find(x=>x.id===i),id=++epoch;
 const series=await call('usage',{days,app:i,series:true});
 if(id!==epoch)return;
 article.innerHTML='<div class="line">'+btn('← 返回','back')+'<h1>'+esc(r.app)+'</h1></div>'+
 section('可执行文件','<code>'+esc(r.path)+'</code><p>本行最近观测于 '+date(r.last)+'</p>',btn('查看限网步骤','go:4'))+
 section('最近分时明细',list(series.rows,true)+(series.more?hint('仅显示前 100 条，请缩小时间范围或使用 MCP 分页。'):''));
 $('main').scrollTop=0;return
 }
 if(act==='revoke')return ask('撤销当前授权','已发放的配置和未处理提案将同时失效。',async()=>{await call('revoke');await render()});
 if(act==='pair'){
 const d=Number($('#scope').value),plan=$('#plan').checked;
 if(!Number.isInteger(d)||d<1||d>180)throw Error('授权范围为 1–180 天');
 return ask('授权一个本机客户端','最多读取 '+d+' 天的脱敏汇总和安全状态。'+(plan?'可提交待确认提案。':'只读。')+'新授权会替换旧授权。',async()=>{
 const cfg=await call('pair',{days:d,plan});await render();
 ask('复制到受信任的 MCP 客户端','该配置包含密钥，仅显示一次。请勿发到聊天或提交到仓库。',null,JSON.stringify(cfg,null,2))
 })
 }
 if(act==='approve'){const p=data.access.pending.find(x=>x.id===i);return change(p.key,p.value,p)}
 if(act==='reject'){await call('decide',{id:i,approve:false});return render()}
 if(act==='check'){
 const el=$('#security');el.innerHTML=empty('正在读取 Windows 防护状态…');
 try{
 const x=await call('security'),d=x.defender;
 const on=v=>badge(v===true||v==='True'?'开启':v===false||v==='False'?'关闭':'未知');
 el.innerHTML=row('实时保护','由 Windows 报告。',on(d?.RealTimeProtectionEnabled))+row('防篡改保护','',on(d?.IsTamperProtected))+row('安全情报','距上次更新',badge(d?.AntivirusSignatureAge!=null?d.AntivirusSignatureAge+' 天':'未知'))+
 (x.firewall||[]).map(p=>row('防火墙 · '+p.Name,'',on(p.Enabled))).join('')+(!x.firewall?hint('防火墙状态未知，请打开安全中心复核。'):'');
 }catch(e){el.innerHTML=empty('读取失败，请打开 Windows 安全中心。');throw e}return
 }
 if(act==='retry')await call('retry');
 return render()
}
document.addEventListener('click',e=>{const b=e.target.closest('[data-act]');if(b)action(b.dataset.act).catch(fail)});
$('#refresh').onclick=()=>render().catch(fail);
$('#theme').onclick=()=>document.documentElement.classList.toggle('dark');
window.addEventListener('error',e=>fail(e.error||e.message));
(async()=>{
 await render();
 if(smoke){
 const tested=[];
 for(let i=0;i<pages.length;i++){await render(i);if($('h1').textContent!==pages[i]||!$('section'))throw Error('page '+i);tested.push(i)}
 window.ipc.postMessage(JSON.stringify({op:'result',ok:true,pages:tested.length}))
 }else{
 setInterval(()=>{if(page===0&&$('#period')&&!document.hidden&&!modal.open)render().catch(fail)},15000);
 }
})().catch(fail);
