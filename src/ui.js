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
const names={agent_limit:'Agent 访问上限（天）',retention:'保留天数',enabled:'静默记录',background:'关闭窗口后继续记录',pause_goal:'暂停到期提醒',interval:'写入间隔（秒）',pair:'创建授权 · 天数',revoke:'撤销授权',reject:'拒绝提案'};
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
 const timeout=setTimeout(()=>{jobs.delete(n);reject(Error('读取超时，请稍后刷新'))},op==='apply_system'?180000:20000);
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
 if(config.pause_goal){
 const pause=await call('pause_calendar').catch(()=>null);if(epoch!==id)return;
 if(!pause||pause.state!=='paused'||!pause.review_date)html+=section('更新暂停提醒',row(pause?.state==='paused'?'请复核暂停时间':'请核对 Windows 更新状态',pause?.expiration?'系统记录的到期日为 '+date(pause.expiration):'当前无法确认暂停日期。',btn('查看更新','go:5')));
 }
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
 const editable=raw.filter(r=>r.editable), paused=editable.filter(r=>!r.enabled);
 html+='<div class="grid">'+metric('可管理',editable.length+' 项','按登录入口分别操作','blue')+metric('已关闭自启',paused.length+' 项','可恢复或重新启用','green')+metric('仅查看',(raw.length-editable.length)+' 项','含受保护程序和系统服务')+'</div>';
 html+=section('自启入口','<div id="results">'+startupRows(raw)+'</div>','<input id="search" placeholder="搜索 WPS、vivo 或类型">'+btn('系统启动应用','open:startup'));
 if(s.tasks_unreadable||s.services_unreadable||s.folders_unreadable)html+=hint('部分启动来源无法读取，请检查权限。');
 html+=hint('Run 和启动目录会保留备份。计划任务开关影响该任务的全部触发器。服务仅支持已识别的 vivo 同步组件，关闭自启将改为手动。不会结束正在运行的程序。');
 }else if(page===4){
 const f=await call('firewall');if(epoch!==id)return;
 raw=f.rules;
 const pickerHtml='<select id="process" aria-label="选择运行中的程序"><option value="">从正在运行的程序中选择…</option>'+f.processes.map(p=>'<option value="'+esc(p)+'">'+esc(p.split('\\').pop()+'　·　'+p)+'</option>').join('')+'</select>';
 html+=section('阻止程序直接联网','<div class="program">'+pickerHtml+'<div class="line"><input id="exe" aria-label="程序完整路径" placeholder="或粘贴 EXE 的完整路径">'+btn('阻止联网','block',true)+'</div></div>',btn('历史应用','go:2'));
 html+=hint(f.ready?'当前网络防火墙已开启。规则覆盖所有网络，包括局域网。系统、远控、代理及安全组件受保护。':'活动防火墙未开启或受组织策略限制。请先检查防护状态。',f.ready);
 html+=section('已管理的出站规则 · '+raw.length,raw.length?raw.map((r,i)=>row(r.path.split('\\').pop()+'　·　'+(!r.exists?'程序已移动或卸载':r.configured?'已写入阻止规则':'规则已变更或停用'),r.path,btn('解除限制','unblock:'+i))).join(''):empty('还没有出站限制。新安装的软件默认只记录。'),btn('高级防火墙','open:firewall'));
 html+=hint('规则按完整路径生效。应用换路径、独立更新器、本机代理和共享服务需要分别核对。请重新建立连接验证，解除限制只移除本应用的规则。');
 }else if(page===5){
 const u=await call('updates');if(epoch!==id)return;
 const label={paused:'暂停中',unknown:'待核实',resumed:'已恢复',expired:'已到期'}[u.state];
 const p=u.policy, managed={owned:'已写入关闭策略',available:'可配置',managed:'已存在管理策略',external:'已有外部设置',conflict:'检测到策略冲突'}[p.state];
 const agent=({0:'未配置',1:'已禁用',2:'下载前通知',3:'安装前通知',4:'计划安装'})[u.agent_report?.level]||'无法读取';
 const edition=({Core:'家庭版',CoreSingleLanguage:'家庭单语言版',CoreCountrySpecific:'家庭中文版',Professional:'专业版',Enterprise:'企业版',Education:'教育版'})[p.edition]||p.edition||'版本未知';
 const toggle=p.state==='owned'?btn('恢复原配置','policy:restore_updates'):p.state==='available'?btn('写入关闭策略','policy:disable_updates',true):badge('仅查看');
 html+=section('自动更新策略',row('请求关闭自动更新','策略保留至手动恢复。长期关闭可能推迟安全修复。',toggle)+row('NoAutoUpdate',managed+'　·　'+(p.value==null?'未配置':'值为 '+p.value),badge(edition))+row('Windows 更新代理反馈','旧版接口仅供参考，无法证明系统已停止检查。',badge(agent)));
 const report=p.state==='owned'&&u.agent_report?.level!==1?'当前代理未报告禁用，请勿依赖此策略阻止更新。':p.edition?.startsWith('Core')?'家庭版实测未确认长期停更。':'此设置无法保证停止所有检查。';
 html+=hint(report+' 保留手动更新入口，不修改更新服务、Defender 或已有暂停日期。');
 html+=section('Windows 暂停日历',row('系统暂停状态','单次暂停最长 35 天，需在系统设置中调整。',badge(label))+row('功能更新到期',date(u.feature),'')+row('质量更新到期',date(u.quality),'')+row('到期前 7 天提醒','仅在运行概览中提示，无后台弹窗。',btn(config.pause_goal?'关闭提醒':'开启提醒','toggle:pause_goal'))+row('建议复核',u.policy_key_present?'请核对组织管理状态。':u.review_date|| (u.suggested_date?'建议在系统中选择不晚于 '+u.suggested_date+' 的日期。':'请核对系统日历。'),btn('打开 Windows 更新','open:updates')));
 html+=section('第三方更新',row('独立更新程序','检查安装目录中的 Update、Updater 等独立程序。',btn('查看联网规则','go:4')));
 }else if(page===6){
 const prefs=await call('promotions');
 html+=section('Windows 安全中心','<div id="security">'+row('Defender 与防火墙','仅在点击检查时读取状态。',btn('检查状态','check',true))+'</div>',btn('打开安全中心','open:security'));
 html+=section('广告与推荐偏好',prefs.map(x=>row(x.name,'当前用户配置，未设置时由系统决定。',badge(({0:'已配置关闭',1:'已配置开启'})[x.configured]||'未设置或不可读'))).join('')+'<div class="line">'+btn('隐私设置','open:ads')+btn('开始菜单','open:start')+btn('通知管理','open:notifications')+'</div>');

 }else if(page===7){
 const a=state.access,g=a.grant;
 html+=section('访问限制',row('历史查询上限','同时受配对天数与保留时长限制。Agent 只能建议收紧上限。','<input type="number" min="1" max="180" id="cap" value="'+config.agent_limit+'"> 天 '+btn('保存','cap')));
 html+=section('本机 MCP · stdio',row(g?'已配对':'未开启',g?('可查 '+Math.min(g.days,config.agent_limit,config.retention)+' 天 · '+(g.plan?'允许提案':'只读')+' · 到期 '+date(g.until)):'一次仅授权一个客户端，30 天后过期。',g?btn('撤销授权','revoke'):'')+'<div class="line"><label>可查询天数<input type="number" id="scope" min="1" max="180" value="'+Math.min(7,config.retention)+'"></label><label><input type="checkbox" id="plan">允许提交提案</label><div class="grow"></div>'+btn(g?'替换配对':'生成客户端配置','pair',true)+'</div>');
 html+=hint('只向信任的客户端提供配置。客户端可能把脱敏汇总传给云端模型。配对密钥仅显示一次，请勿上传或分享。');
 html+=section('等待本机确认',a.pending.length?a.pending.map(p=>row(p.key.startsWith('system.')?describe(p.key):names[p.key]+'　'+config[p.key]+' → '+p.value,'截止 '+date(p.until),btn('拒绝','reject:'+p.id)+btn('复核','approve:'+p.id,true))).join(''):empty('没有待处理的提案'));
 }else if(page===8){
 const history=await call('audit');
 html+=section('变更历史',table(['时间','来源','项目','原值','新值',''],history.map(r=>[date(r.utc),r.actor==='local'?'本机':'Agent + 本机',esc(describe(r.key)),r.before??'—',r.after??'—',r.revision===config.revision?btn('恢复','undo:'+r.key+':'+r.before):''])));
 }else{
 html+=section('静默记录',row('联网记录','暂停后不再写入新的网络活动。',btn(config.enabled?'暂停记录':'恢复记录','toggle:enabled'))+
 row('关闭窗口后继续记录','仅在本次登录期间有效。再次打开窗口可以停止记录。',btn(config.background?'已开启 · 关闭':'开启','toggle:background'))+
 row('保留时间','1–730 天，缩短后将立即删除过期记录。','<input type="number" id="days" min="1" max="730" value="'+config.retention+'"> 天 '+btn('保存','save'))+
 row('写入间隔','更短的间隔会增加写盘次数。','<select id="interval">'+[10,30,60,120].map(n=>'<option '+(config.interval===n?'selected':'')+' value="'+n+'">'+n+' 秒</option>').join('')+'</select>'));
 html+=section('存储与隐私',row('数据目录',state.folder,badge(bytes(state.size)))+row('网络元数据','本地存储程序路径和汇总。不会写入数据包内容、域名、远端 IP 或命令行。','')+row('客户端授权','控制 Agent 可查询的天数，并复核提案。',btn('管理授权','go:7')));
 }
 if(epoch!==id)return;
 article.innerHTML=html;
 if($('#process'))$('#process').onchange=e=>{$('#exe').value=e.target.value};
 if($('#period'))$('#period').onchange=e=>{days=Number(e.target.value);offset=0;render().catch(fail)};
 if($('#interval'))$('#interval').onchange=e=>{const i=Number(e.target.value);e.target.value=config.interval;change('interval',i)};
 if($('#search'))$('#search').oninput=e=>{
 const subset=raw.filter(r=>[r.app,r.path,r.name,r.kind].join(' ').toLowerCase().includes(e.target.value.toLowerCase()));
 $('#results').innerHTML=page===3?startupRows(subset):list(subset)
 }
}
function startupRows(rows){
 return table(['名称','来源','范围','自启状态','操作'],rows.map(r=>[
 '<span title="'+esc(r.name)+'">'+esc(r.name)+'</span>',esc(r.kind),esc(r.scope),r.enabled?(r.kind==='服务'?'自动':'已登记'):(r.kind==='服务'?'手动':'已关闭'),r.editable?btn(r.enabled?'关闭自启':'启用自启','startup:'+r.id):badge('只读')
 ]))
}
const opNames={block:'阻止直接联网',unblock:'解除联网限制',disable_start:'关闭自启',enable_start:'启用自启',disable_updates:'关闭自动更新',restore_updates:'恢复更新配置'};
function describe(key){
 if(!key.startsWith('system.'))return names[key]||key;
 const [,op,failed]=key.split('.');
 return (opNames[op]||op)+(failed?' · 未完成':'')
}
let modifying=false;
async function control(action,id){
 if(modifying)throw Error('上一项操作还未完成');
 const req=id?{id}:{action};
 const info=await call('review_system',req);
 ask((id?'Agent 提案 · ':'')+opNames[info.key],info.text+(info.machine?'\n\n此操作可能需要管理员确认。':''),async()=>{
 if(modifying)return;
 modifying=true;
 try{
 await call('apply_system',{...req,token:info.token});
 await render(id?7:['block','unblock'].includes(info.key)?4:page);
 toast(({block:'出站规则已写入并回读，请重新连接验证',unblock:'本应用的阻止规则已移除',disable_updates:'关闭策略已写入，系统是否采纳仍待验证',restore_updates:'自动更新配置已恢复'})[info.key]||'启动设置已更改并回读')
 }finally{modifying=false}
 })
}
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
 if(key==='pause_goal')detail+='\n\n仅控制概览中的到期提醒。实际暂停与恢复请在 Windows 设置中操作。';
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
 if(act==='startup'){const r=raw.find(r=>r.id===arg&&r.editable);if(!r)throw Error('自启项已变化');return control({kind:r.enabled?'disable_start':'enable_start',target:arg})}
 if(act==='policy')return control({kind:arg});
 if(act==='block'){
 const target=arg?raw.find(r=>r.id===i)?.path:$('#exe').value.trim().replace(/^"(.*)"$/,'$1');
 if(!target)throw Error('请先选择程序或输入完整路径');
 return control({kind:'block',target})
 }
 if(act==='unblock')return control({kind:'unblock',target:raw[i].path});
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
 section('可执行文件','<code>'+esc(r.path)+'</code><p>本行最近观测于 '+date(r.last)+'</p>',btn('阻止联网','block:'+r.id,true)+btn('管理规则','go:4'))+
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
 if(act==='approve'){const p=data.access.pending.find(x=>x.id===i);return p.key.startsWith('system.')?control(null,p.id):change(p.key,p.value,p)}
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
 for(let i=0;i<pages.length;i++){await render(i);if($('h1').textContent!==pages[i]||!$('section'))throw Error('page '+i);if(i===3&&!$('#results'))throw Error('startup controls');
 if(i===4&&(!$('#exe')||!$('#process')||!$('[data-act="block"]')))throw Error('firewall controls');
 if(i===5&&!article.textContent.includes('NoAutoUpdate'))throw Error('policy controls');
 if(i===3&&raw.some(r=>r.editable)){
 const target=raw.find(r=>r.editable);
 await action('startup:'+target.id);
 if(!modal.open||!$('#detail').textContent.includes(target.name))throw Error('startup review');
 modal.close();
 }
 if(i===5&&$('[data-act="policy:disable_updates"]')){
 await action('policy:disable_updates');
 if(!modal.open||!$('#detail').textContent.includes('安全修复'))throw Error('policy review');
 modal.close();
 }
 tested.push(i)}
 window.ipc.postMessage(JSON.stringify({op:'result',ok:true,pages:tested.length}))
 }else{
 setInterval(()=>{if(page===0&&$('#period')&&!document.hidden&&!modal.open)render().catch(fail)},15000);
 }
})().catch(fail);
