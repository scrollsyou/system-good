'use strict';
const smoke=__SMOKE__, $=s=>document.querySelector(s), article=$('article');
const pages=['运行概览','联网历史','应用管理','自启管理','联网规则','更新管理','安全与推荐','Agent 接入','操作记录','设置中心'];
const descriptions=[
 '查看本机应用的网络活动与记录质量。数据仅保存在当前电脑。',
 '点击程序看路径和分时明细。未归属流量无法直接限网，可在详情中重新选择程序。',
 '检查曾联网的程序和独立更新进程。不同安装路径分别统计。',
 '服务可在自动与手动之间切换，不会结束当前进程。只读项目可查看保护原因。',
 '新软件默认只观察。Windows 高级防火墙可按程序路径限制直接出站。',
 '分开管理自动更新、服务和驱动。验证只读本机日志，不发起在线检查。',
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

let pane=null,detail=null,detailOffset=0,term='',scope='all',pendingSearch,resizeTimer,renderSerial=0;
const searchBox=label=>'<input id="search" type="search" maxlength="120" autocomplete="off" placeholder="'+esc(label)+'" aria-label="'+esc(label)+'" value="'+esc(term)+'">';
const slot='<div id="results"></div>';
const isUnknown=r=>r.path?.startsWith('[未归属');
const pos=()=>detail?detailOffset:offset;
function setPos(n){if(detail)detailOffset=n;else offset=n}
function pager(n,limit,total){
 if(!total)return '';
 const last=Math.ceil(total/limit),current=Math.floor(n/limit)+1;
 const key=(label,k,disabled)=>'<button '+(disabled?'disabled':'')+' data-act="turn:'+k+'">'+label+'</button>';
 let links='';
 const items=new Set([1,current-1,current,current+1,last].filter(x=>x>0&&x<=last));
 let prev=0;
 for(const x of [...items].sort((a,b)=>a-b)){
 if(x>prev+1)links+='<span>…</span>';
 links+=x===current?'<strong aria-current="page">'+x+'</strong>':key(x,x,false);prev=x
 }
 return '<div class="pager"><span class="summary">'+(n+1)+'–'+Math.min(total,n+limit)+' / '+total+' 条</span><div class="grow"></div>'+
 (last>1?key('上一页',current-1,current===1)+'<div class="indexes">'+links+'</div><span class="compact">'+current+' / '+last+'</span>'+key('下一页',current+1,current===last):'')+'</div>'
}
function capacity(p,container){
 const main=$('main');
 const top=container.getBoundingClientRect().top+main.scrollTop;
 const available=window.innerHeight-top;
 const reserve=(p.cards?0:46)+50+38+(p.extra||0);
 return Math.max(1,Math.min(40,Math.floor((available-reserve)/(p.cards?66:38))))
}
async function fill(){
 const el=$('#results'),p=pane;
 if(!p||!el)return;
 const serial=++renderSerial;
 let limit=capacity(p,el),at=Math.floor(pos()/limit)*limit;
 let rows,total;
 if(p.remote){
 const q={days,offset:at,limit,search:detail?'':term.trim(),app:detail?.id||0,series:!!detail};
 const r=await call('usage',q);
 if(serial!==renderSerial||pane!==p||el!==$('#results'))return;
 rows=r.rows;total=r.total??rows.length;
 if(!rows.length&&at){setPos(0);return fill()}
 if(!detail)raw=rows;
 }else{
 const q=term.trim().toLowerCase();
 const all=p.source.filter(r=>(!q||[r.app,r.path,r.name,r.kind,r.scope,r.reason].join(' ').toLowerCase().includes(q))&&(!p.filter||p.filter(r)));
 total=all.length;
 at=Math.min(at,Math.max(0,Math.floor((total-1)/limit)*limit));
 rows=all.slice(at,at+limit)
 }
 setPos(at);p.limit=limit;p.total=total;
 el.innerHTML=(rows.length?p.view(rows):empty(term||scope!=='all'?'没有匹配项，请调整筛选条件。':p.none||'当前范围暂无记录'))+pager(at,limit,total);
}
function bindFilters(){
 const search=$('#search');
 if(search)search.oninput=e=>{
 term=e.target.value;setPos(0);clearTimeout(pendingSearch);
 ++renderSerial;
 pendingSearch=setTimeout(()=>fill().catch(fail),pane?.remote?180:0)
 };
 const select=$('#scopeFilter');
 if(select){select.value=scope;select.onchange=()=>{scope=select.value;setPos(0);fill().catch(fail)}}
}
window.addEventListener('resize',()=>{
 clearTimeout(resizeTimer);
 resizeTimer=setTimeout(()=>{if(pane)fill().catch(fail)},100)
});
function activityDetails(r){
 const unknown=isUnknown(r);
 const system=r.path==='[System]';
 const info=unknown?'未取得可信的程序路径。这组记录可能来自多个短进程、受限程序或系统流量，不能合并拦截。重新打开目标应用，选择正在运行的 EXE，核对路径后再配规则。':system?'这是系统汇总流量。为避免影响系统和远程连接，不能按此项创建规则。':r.path;
 const controls=unknown?btn('从运行进程选择','chooseProcess',true):system?btn('管理规则','go:4'):btn('阻止联网','block:'+r.id,true)+btn('管理规则','go:4');
 return '<div class="line detailTitle">'+btn('← 返回','back')+'<h1>'+esc(r.app)+'</h1></div>'+
 section(unknown?'为什么无法直接配规则？':system?'系统进程':'可执行文件','<p class="exePath" title="'+esc(info)+'">'+esc(info)+'</p>',controls)+
 section('分时明细（UTC）',slot,badge('最近观测 '+date(r.last)))
}
function coverage(){
 const body=stats.map(s=>[modes[s.source],date(s.first)+' 至 '+date(s.last),s.batches+' 批 · 已知丢失 '+s.lost+' 条'].join('\n')).join('\n\n');
 ask('采集覆盖',body||'当前还没有数据')
}
function managedRules(rows){
 return rows.map(r=>row(r.path.split('\\').pop()+'　·　'+(!r.exists?'程序已移动或卸载':r.configured?'已写入阻止规则':'规则已变更或停用'),r.path,btn('解除限制','unblock:'+r.id))).join('')
}
function list(rows,series=false){
 const max=Math.max(1,...rows.map(r=>r.tx+r.rx));
 return table([series?'时段（UTC）':'应用','范围','协议','接收 ↓','发送 ↑','TCP 建连','采样次数'],rows.map(r=>[
 series?new Date(r.utc*1000).toISOString().slice(0,r.period===3600?13:10).replace('T',' '):btn(r.app,'app:'+r.id)+'<div class="bar"><i style="width:'+r.rx*100/max+'%"></i><em style="width:'+r.tx*100/max+'%"></em></div>',
 esc(routes[r.route]),esc(r.protocol.toUpperCase()),r.rx||r.tx||r.opens?bytes(r.rx):'—',r.rx||r.tx||r.opens?bytes(r.tx):'—',r.opens||'—',r.samples||'—'
 ]))
}
let updateView='controls', recentChecks=[];
function updateTabs(){
 const tabs=[['controls','更新控制'],['verify','验证实际效果'],['calendar','暂停与顺延']];
 return '<div class="line wu-tabs">'+tabs.map(([key,label])=>btn(label,'wu:'+key,updateView===key)).join('')+'</div>'
}
function updateOptions(u){
 const p=u.policy, d=p.drivers||{}, s=u.service||{};
 const edition=({Core:'家庭版',CoreSingleLanguage:'家庭单语言版',CoreCountrySpecific:'家庭中文版',Professional:'专业版',Enterprise:'企业版',Education:'教育版'})[p.edition]||p.edition||'版本未知';
 const states={owned:'已写入',available:'可配置',managed:'存在管理策略',external:'外部已设置',conflict:'配置冲突',busy:'运行中，稍后刷新',reset:'已被恢复',unsupported:'不支持该配置',unavailable:'无法读取'};
 const state=x=>states[x.state]||'未知';
 const toggle=(x,on,off,label)=>x.state==='owned'?btn('恢复原配置','policy:'+off):x.state==='available'?btn(label,'policy:'+on):badge(state(x));
 const agent=({0:'未配置',1:'已禁用',2:'下载前通知',3:'安装前通知',4:'计划安装'})[u.agent_report?.level];
 const au='NoAutoUpdate '+(p.value==null?'未配置':'= '+p.value)+' · '+state(p)+(agent?' · 旧版代理反馈为'+agent:'');
 const serviceType=({2:'自动',3:'手动',4:'禁用'})[s.start]||'未知';
 const service='wuauserv · '+serviceType+(s.stopped==null?'':s.stopped?' · 已停止':' · 正在运行或切换中');
 const warn=s.state==='reset'?'原限制已失效，请核对实际记录。':s.state==='busy'?'等待服务自然停止后可操作。':'仅限制启动，Windows 可能重新启用。';
 const control=s.state==='reset'?btn('清除旧标记','policy:restore_update_service'):toggle(s,'restrict_update_service','restore_update_service','限制启动');
 let html=section('Windows 更新',row('请求关闭自动更新',au+'。长期关闭可能推迟安全修复。',toggle(p,'disable_updates','restore_updates','写入关闭策略'))+
 row('更新服务 · 实验功能',service+'。'+warn+'可能影响手动更新、商店和安全情报。',control)+
 row('质量更新中排除驱动 · 实验功能',state(d)+'。不影响厂商更新程序，可能错过驱动修复。',toggle(d,'exclude_drivers','restore_drivers','排除驱动')),badge(edition));
 let note=p.edition?.startsWith('Core')?'家庭版可能忽略更新策略。':'更新策略无法保证停止所有检查。';
 if(p.state==='owned')note+='关闭策略已写入，仍需核对后台是否有扫描。';
 html+=hint(note+' 各开关可单独恢复，均不改变暂停日期。');
 return html+section('第三方更新',row('独立更新程序','检查应用目录中的 Update、Updater 等程序。',btn('查看联网规则','go:4')))
}
function verification(r){
 const e=r.events, n=r.background_checks;
 recentChecks=r.recent_checks||[];
 const range=(r.after_change?'上次策略或服务操作后':'最近 7 个 UTC 自然日内')+' · '+date(r.from)+' 至 '+date(r.until);
 const note=n?'发现 '+n+' 次后台在线检查，其中 '+r.completed+' 次报告成功完成。':'没有确认后台在线检查，无法据此证明已停更。';
 const checked=n?'最近一次在 '+date(r.last_check):'仅识别 Windows 更新协调器对 Windows Update 的非交互在线检查。';
 const activity=(title,c)=>row(title,c.last_install?'最近安装于 '+date(c.last_install):'未发现安装成功记录',badge('下载 '+c.downloaded+'　安装成功 '+c.installed+'　失败 '+c.failed));
 return section('后台在线检查','<p class="wu-range">'+esc(range)+'</p>'+hint(note+' '+checked),(recentChecks.length?btn('检查明细','checkTimes:0'):'')+btn('重新验证','wu:verify'))+
 section('下载与安装记录',activity('Windows 11 系统补丁',e.windows)+activity('Defender',e.defender)+activity('Microsoft Store',e.store)+activity('其他或无法分类',e.other))+
 '<p class="wu-note">'+esc('读取 '+r.files+' 个 ETL 文件，'+r.failed_sources+' 个来源读取失败。'+(r.partial?'证据有限。':'')+'仅统计已有日志，分类依赖事件标题及服务。记录可能轮换或缺失，检查不代表安装。')+'</p>'
}
function updateCalendar(u){
 const label={paused:'暂停中',unknown:'待核实',resumed:'已恢复',expired:'已到期'}[u.state];
 const r=u.renewal||{state:'unknown'};
 const status={off:'未开启',unknown:'读取失败',aligned:'已登记 · 日期一致',pending:'已登记 · 待核实',review:'需重新确认',task_error:'检查计划任务',overdue:'已错过运行时间，请核对任务'}[r.state];
 const text=r.state==='review'?'已手动改期、暂停状态有变或写入失败，请移除后重新核对。':r.state==='task_error'?'计划任务或执行副本异常，无法保证每天运行。':r.state==='off'&&!r.eligible?'请先在 Windows 暂停更新，并核对管理策略和两类更新的暂停状态。':'管理员登录和每天 08:00 检查。每天延后一天，漏跑补算，最多至今天起 35 天。';
 let controls=r.state==='off'?(r.eligible?btn('开启每日顺延','policy:enable_daily_pause',true):btn('打开 Windows 更新','open:updates')):r.state==='unknown'?badge('无法配置'):btn('停止顺延','policy:stop_daily_pause');
 const display=(a,b)=>a&&a===b?date(a):'功能 '+date(a)+' · 质量 '+date(b);
 let result=section('每日顺延 · 实验功能',row(status,text,controls)+(r.checked?row('上次核对 '+date(r.checked),'开启前的到期时间为 '+date(r.original),r.can_restore?btn('停止并还原日期','policy:restore_daily_pause'):''):''),badge(label));
 result+=section('暂停日历',row('日历请求 · 功能更新到期 / 质量更新到期',display(u.feature,u.quality),btn('Windows 更新','open:updates'))+
 row('内部策略记录',display(u.policy_feature,u.policy_quality),badge(u.dates_aligned?'日期一致':'未确认一致'))+
 row('到期前 7 天提醒','仅在运行概览中提示。',btn(config.pause_goal?'关闭提醒':'开启提醒','toggle:pause_goal')));
 return result+hint(u.dates_aligned?'日期一致不代表永久停更。请定期验证实际效果，并及时安装安全修复。':'日历与内部记录尚未确认一致。请按较早的到期时间复核，不要依赖自动顺延。')
}
async function render(which=page){
 if(which===5&&page!==5)updateView='controls';
 const id=++epoch;
 clearTimeout(pendingSearch);++renderSerial;pane=null;
 if(which!==page){offset=0;term='';scope='all';detail=null}
 $('main').scrollTop=0;
 page=which;
 const state=await call('state');if(epoch!==id)return;
 data=state;config=data.config;stats=data.health.stats;days=Math.min(days,config.retention);navigation();
 let html='<h1>'+pages[page]+'</h1><p class="lead">'+descriptions[page]+'</p>';
 if(detail){
 html=activityDetails(detail);
 pane={remote:true,view:rows=>list(rows,true)};
 }else if(page<=2){
 const controls='<div class="line">'+(page?searchBox('搜索全部应用或路径'):'')+picker()+'</div>';
 if(page===0){
 const latest=stats[0],source=modes[latest?.source]||'等待数据';
 html+='<div class="grid">'+metric('采集方式',source,latest?date(latest.last):'尚未写入',live()?'green':'')+metric('记录保留',config.retention+' 天','每 '+config.interval+' 秒写入一次','blue')+metric('历史库占用',bytes(state.size),'含尚未合并的日志')+'</div>';
 if(!config.enabled||!live()||latest.source!=='etw')html+=hint(!config.enabled?'采集已暂停。历史数据仍可查询。':!live()?'未收到最新记录。请检查目录权限或重试采集。':'TCP 快照只能反映观察次数，无法换算字节数。');
 if(config.pause_goal){
 const pause=await call('pause_summary').catch(()=>null);if(epoch!==id)return;
 if(!pause||pause.state!=='paused'||!pause.review_date||!pause.dates_aligned||['review','overdue','unknown'].includes(pause.renewal?.state))html+='<div class="line reminder">请核对 Windows 暂停到期日 '+date(pause?.expiration?Math.min(pause.expiration,pause.policy_feature||Infinity,pause.policy_quality||Infinity):0)+btn('核对日期','calendar')+'</div>';
 }
 html+=section('应用活动',slot,controls+btn('全部历史 →','go:1'));
 html+='<div class="line shortcuts">'+btn(config.enabled?'暂停记录':'恢复记录','toggle:enabled')+(!live()&&config.enabled?btn('重试采集','retry'):'')+'<div class="grow"></div>'+btn('Agent 提案 · '+state.access.pending.length,'go:7')+'</div>';
 }else{
 html+=section(page===1?'按网络范围汇总':'按程序查看',slot,controls+(page===1?btn('采集覆盖','coverage'):''));
 }
 pane={remote:true,view:rows=>list(rows),extra:page===0?56:0};
 }else if(page===3){
 const s=await call('startup');if(epoch!==id)return;
 raw=s.rows;
 const editable=raw.filter(r=>r.editable), paused=editable.filter(r=>!r.enabled);
 html+='<div class="grid">'+metric('可管理',editable.length+' 项','按登录入口分别操作','blue')+metric('已关闭自启',paused.length+' 项','可恢复或重新启用','green')+metric('只读',(raw.length-editable.length)+' 项','点「查看原因」了解详情')+'</div>';
 if(s.tasks_unreadable||s.services_unreadable||s.folders_unreadable)html+=hint('部分启动来源无法读取，请检查权限。');
 const scopePicker='<select id="scopeFilter" aria-label="筛选自启状态"><option value="all">全部入口</option><option value="edit">可管理</option><option value="off">已关闭自启</option><option value="service">仅服务</option><option value="locked">只读</option></select>';
 html+=section('自启入口',slot,searchBox('搜索名称、类型或原因')+scopePicker+btn('启动应用','open:startup')+btn('服务','open:services'));
 pane={source:raw,view:startupRows,filter:r=>({all:true,edit:r.editable,off:!r.enabled,service:r.kind==='服务',locked:!r.editable})[scope]};
 }else if(page===4){
 const f=await call('firewall');if(epoch!==id)return;
 raw=f.rules;
 const pickerHtml='<select id="process" aria-label="选择运行中的程序"><option value="">从正在运行的程序中选择…</option>'+f.processes.map(p=>'<option value="'+esc(p)+'">'+esc(p.split('\\').pop()+'　·　'+p)+'</option>').join('')+'</select>';
 html+=section('阻止程序直接联网','<div class="program">'+pickerHtml+'<div class="line"><input id="exe" aria-label="程序完整路径" placeholder="或粘贴 EXE 的完整路径">'+btn('阻止联网','block',true)+'</div></div>',btn('历史应用','go:2'));
 html+=hint(f.ready?'防火墙已开启。规则覆盖局域网和外网，仅匹配完整路径。代理、独立更新器和新路径需另行核对。':'活动防火墙未开启或受组织策略限制。请先检查防护状态。',f.ready);
 html+=section('出站规则 · '+raw.length,slot,searchBox('搜索规则路径')+btn('高级防火墙','open:firewall'));
 pane={source:raw,view:managedRules,cards:true,none:'还没有出站限制。新安装的软件默认只记录。'};
 }else if(page===5){
 html+=updateTabs();
 if(updateView==='verify'){
 article.innerHTML=html+hint('正在读取本地日志，不会发起检查更新。');
 const report=await call('updates_verify');if(epoch!==id)return;
 html+=verification(report)
 }else{
 const u=await call(updateView==='calendar'?'pause_calendar':'updates');if(epoch!==id)return;
 html+=updateView==='calendar'?updateCalendar(u):updateOptions(u)
 }
 }else if(page===6){
 const prefs=await call('promotions');
 html+=section('Windows 安全中心','<div id="security">'+row('Defender 与防火墙','仅在点击检查时读取状态。',btn('检查状态','check',true))+'</div>',btn('打开安全中心','open:security'));
 html+=section('广告与推荐偏好',prefs.map(x=>row(x.name,'当前用户配置，未设置时由系统决定。',badge(({0:'已配置关闭',1:'已配置开启'})[x.configured]||'未设置或不可读'))).join('')+'<div class="line">'+btn('隐私设置','open:ads')+btn('开始菜单','open:start')+btn('通知管理','open:notifications')+'</div>');

 }else if(page===7){
 const a=state.access,g=a.grant;
 html+='<details id="limits"><summary>历史查询上限 · '+config.agent_limit+' 天</summary>'+row('调整上限','同时受配对天数与保留时长限制。','<input type="number" min="1" max="180" id="cap" value="'+config.agent_limit+'"> 天 '+btn('保存','cap'))+'</details>';
 html+=section('本机 MCP · stdio',row(g?'已配对':'未开启',g?('可查 '+Math.min(g.days,config.agent_limit,config.retention)+' 天 · '+(g.plan?'允许提案':'只读')+' · 到期 '+date(g.until)):'一次仅授权一个客户端，30 天后过期。',g?btn('撤销授权','revoke'):'')+'<div class="line"><label>可查询天数<input type="number" id="scope" min="1" max="180" value="'+Math.min(7,config.retention)+'"></label><label><input type="checkbox" id="plan">允许提交提案</label><div class="grow"></div>'+btn(g?'替换配对':'生成客户端配置','pair',true)+'</div>');
 html+=hint('只向信任的客户端提供配置。客户端可能把脱敏汇总传给云端模型。配对密钥仅显示一次，请勿上传或分享。');
 html+=section('等待本机确认',slot);
 pane={cards:true,source:a.pending,none:'没有待处理的提案',view:rows=>rows.map(p=>row(p.key.startsWith('system.')?describe(p.key):names[p.key]+'　'+config[p.key]+' → '+p.value,'截止 '+date(p.until),'<div class="line">'+btn('拒绝','reject:'+p.id)+btn('复核','approve:'+p.id,true)+'</div>')).join('')};
 }else if(page===8){
 const history=await call('audit');
 html+=section('变更历史',slot);
 pane={source:history,view:rows=>table(['时间','来源','项目','原值','新值',''],rows.map(r=>[date(r.utc),r.actor==='local'?'本机':'Agent + 本机',esc(describe(r.key)),r.before??'—',r.after??'—',r.revision===config.revision?btn('恢复','undo:'+r.key+':'+r.before):'']))};
 }else{
 const login=await call('login_status');if(epoch!==id)return;
 const loginBtn=login==='on'?btn('关闭登录自启','policy:disable_login'):login==='off'?btn('开启登录自启','policy:enable_login'):badge(login==='conflict'?'同名项来自其他位置':'读取失败');
 html+=section('启动方式',row('登录时打开 System Good','仅当前账户。沿用静默记录设置，每日顺延使用独立任务。',loginBtn));
 html+=section('静默记录',row('联网记录','暂停后不再写入新的网络活动。',btn(config.enabled?'暂停记录':'恢复记录','toggle:enabled'))+
 row('关闭窗口后继续记录','仅在本次登录期间有效。再次打开窗口可以停止记录。',btn(config.background?'已开启 · 关闭':'开启','toggle:background'))+
 row('保留时间','1–730 天，缩短后将立即删除过期记录。','<input type="number" id="days" min="1" max="730" value="'+config.retention+'"> 天 '+btn('保存','save'))+
 row('写入间隔','更短的间隔会增加写盘次数。','<select id="interval">'+[10,30,60,120].map(n=>'<option '+(config.interval===n?'selected':'')+' value="'+n+'">'+n+' 秒</option>').join('')+'</select>'));
 html+=section('存储与隐私',row('数据目录',state.folder,badge(bytes(state.size)))+row('网络元数据','本地存储程序路径和汇总。不会写入数据包内容、域名、远端 IP 或命令行。','')+row('客户端授权','控制 Agent 可查询的天数，并复核提案。',btn('管理授权','go:7')));
 }
 if(epoch!==id)return;
 article.classList.toggle('paged',!!pane);
 article.dataset.page=page;
 article.innerHTML=html;
 if($('#process'))$('#process').onchange=e=>{$('#exe').value=e.target.value};
 if($('#period'))$('#period').onchange=e=>{days=Number(e.target.value);offset=0;render().catch(fail)};
 if($('#interval'))$('#interval').onchange=e=>{const i=Number(e.target.value);e.target.value=config.interval;change('interval',i)};
 if($('#limits'))$('#limits').ontoggle=()=>fill().catch(fail);
 bindFilters();
 if(pane)await fill();
}
function startupRows(rows){
 return table(['名称','来源','范围','自启状态','操作'],rows.map(r=>[
 '<span title="'+esc(r.name)+'">'+esc(r.name)+'</span>',esc(r.kind),esc(r.scope),r.enabled?(r.kind==='服务'?'自动':'已登记'):(r.kind==='服务'?'手动':'已关闭'),r.editable?btn(r.kind==='服务'?(r.enabled?'改为手动':'改为自动'):(r.enabled?'关闭自启':'启用自启'),'startup:'+r.id):'<button class="locked" data-act="reason:'+esc(r.id)+'" title="'+esc(r.reason)+'">只读 · 查看原因</button>'
 ]))
}
const opNames={block:'阻止直接联网',unblock:'解除联网限制',disable_start:'关闭自启',enable_start:'启用自启',disable_updates:'关闭自动更新',restore_updates:'恢复更新配置',restrict_update_service:'限制更新服务启动',restore_update_service:'恢复更新服务',exclude_drivers:'排除驱动更新',restore_drivers:'恢复驱动策略',enable_daily_pause:'开启每日顺延',stop_daily_pause:'停止每日顺延',restore_daily_pause:'停止顺延并还原日期',enable_login:'开启登录自启',disable_login:'关闭登录自启'};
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
 toast(({block:'出站规则已写入并回读，请重新连接验证',unblock:'本应用的阻止规则已移除',disable_updates:'关闭策略已写入，系统是否采纳仍待验证',restore_updates:'自动更新配置已恢复',restrict_update_service:'启动限制已写入，请定期验证实际效果',restore_update_service:'已核对服务原配置并清除标记',exclude_drivers:'排除驱动策略已写入，系统是否采纳仍待验证',restore_drivers:'原驱动策略已恢复',enable_daily_pause:'已登记顺延任务，明天起检查日期',stop_daily_pause:'已停止顺延，保留现有日期',restore_daily_pause:'已停止顺延，原日期已写回，请核对内部记录',enable_login:'已登记登录自启',disable_login:'已移除登录自启'})[info.key]||'启动设置已更改并回读')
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
 if(act==='go'){detail=null;return render(i)}
 if(act==='calendar'){detail=null;await render(5);if(page===5)return action('wu:calendar');return}
 if(act==='back'){detail=null;return render()}
 if(act==='turn'){
 if(!pane?.limit||!(i>=1&&i<=Math.ceil(pane.total/pane.limit)))return;
 setPos((i-1)*pane.limit);return fill()
 }
 if(act==='coverage')return coverage();
 if(act==='reason'){
 const r=raw.find(r=>r.id===arg&&!r.editable);if(!r)return;
 return ask(r.name+' · 只读',r.kind+' · '+r.scope+'\n\n'+r.reason+(r.kind==='服务'?'\n\n可通过本页「服务」查看 Windows 服务属性。':''))
 }
 if(act==='chooseProcess'){
 await render(4);
 $('#process')?.focus();toast('请重新打开目标程序，按名称和完整路径选择。历史记录不会被改写。');return
 }
 if(act==='startup'){const r=raw.find(r=>r.id===arg&&r.editable);if(!r)throw Error('自启项已变化');return control({kind:r.enabled?'disable_start':'enable_start',target:arg})}
 if(act==='wu'&&page===5&&['controls','verify','calendar'].includes(arg)){updateView=arg;return render()}
 if(act==='checkTimes'&&page===5&&i>=0&&i<recentChecks.length){
 const rows=recentChecks.slice(i,i+6).map(x=>date(x.utc)+'　'+(x.completed?'已完成':'未确认完成'));
 const turns=(i>=6?btn('上一页','checkTimes:'+(i-6)):'')+(i+6<recentChecks.length?btn('下一页','checkTimes:'+(i+6)):'');
 ask('后台在线检查 · '+(1+i/6)+' / '+Math.ceil(recentChecks.length/6),'Windows 更新协调器 → Windows Update\n非交互在线检查，最多展示最近 64 条。\n\n'+rows.join('\n'));
 if(turns)$('#detail').insertAdjacentHTML('beforeend','<div class="line wu-turn">'+turns+'</div>');
 return
 }
 if(act==='policy')return control({kind:arg});
 if(act==='block'){
 const target=arg?raw.find(r=>r.id===i)?.path:$('#exe').value.trim().replace(/^"(.*)"$/,'$1');
 if(!target)throw Error('请先选择程序或输入完整路径');
 return control({kind:'block',target})
 }
 if(act==='unblock')return control({kind:'unblock',target:raw.find(r=>r.id===arg)?.path});
 if(act==='open')return call('open',{panel:arg});
 if(act==='toggle')return change(arg,1-config[arg]);
 if(act==='save')return change('retention',Number($('#days').value));
 if(act==='cap')return change('agent_limit',Number($('#cap').value));
 if(act==='undo')return change(arg,Number(v));
 if(act==='app'){
 const r=raw.find(x=>x.id===i);
 if(!r)throw Error('此记录已变化，请刷新');
 detail=r;detailOffset=0;return render()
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
 const tested=[],layouts=[];
 function measure(section){
 const m=$('main'),box=$('#results'),table=box?.querySelector('.table');
 if(!box)return;
 layouts.push({section,rows:box.querySelectorAll('tbody tr,.row').length,limit:pane.limit,overflow:m.scrollHeight-m.clientHeight,horizontal:table?table.scrollWidth-table.clientWidth:0});
 }

 for(let i=0;i<pages.length;i++){await render(i);if($('h1').textContent!==pages[i]||!$('section'))throw Error('page '+i);if(i===3&&!$('#results'))throw Error('startup controls');
 if(i===4&&(!$('#exe')||!$('#process')||!$('[data-act="block"]')))throw Error('firewall controls');
 if(i===5){
 const measureUpdate=()=>{const main=$('main');layouts.push({section:updateView,overflow:main.scrollHeight-main.clientHeight,horizontal:main.scrollWidth-main.clientWidth})};
 measureUpdate();
 if(!article.textContent.includes('NoAutoUpdate')||!article.textContent.includes('wuauserv'))throw Error('policy controls');
 for(const k of ['restrict_update_service','exclude_drivers']){
 if($('[data-act="policy:'+k+'"]')){
 await action('policy:'+k);
 if(!modal.open||!$('#detail').textContent.includes('管理员'))throw Error('update confirmation');
 modal.close();
 }
 }
 await action('wu:verify');
 measureUpdate();
 if(!article.textContent.includes('后台在线检查')||!article.textContent.includes('Defender'))throw Error('log verification');
 if(recentChecks.length){
 await action('checkTimes:0');
 if(!modal.open||!$('#detail').textContent.includes(date(recentChecks[0].utc)))throw Error('check details');
 modal.close();
 }
 await action('wu:calendar');
 measureUpdate();
 if(!article.textContent.includes('功能更新到期')||!article.textContent.includes('内部策略记录')||!article.textContent.includes('每日顺延'))throw Error('calendar');
 if($('[data-act="policy:enable_daily_pause"]')){
 await action('policy:enable_daily_pause');
 if(!modal.open||!$('#detail').textContent.includes('35 天'))throw Error('renewal approval');
 modal.close();
 }
 await action('wu:controls');
 }
 measure(i);
 if(pane&&pane.total>pane.limit){
 const limit=pane.limit;
 await action('turn:2');
 if(pos()!==limit)throw Error('pagination '+i+' offset '+pos()+' initial limit '+limit+' final limit '+pane.limit);
 if(i===1){
 const app=raw[0].id;await action('app:'+app);
 measure('detail');
 await action('back');if(pos()!==limit)throw Error('lost offset');
 }
 if(i===3){
 const entry=raw.find(r=>!r.editable);
 if(entry){
 await action('reason:'+entry.id);
 if(!modal.open||!$('#detail').textContent.includes(entry.reason))throw Error('reason');
 modal.close();
 }
 scope='locked';setPos(0);await fill();
 if($('#results [data-act^="startup:"]'))throw Error('locked filter');
 scope='all';
 }
 await action('turn:1');
 }
 if(i===1&&raw.some(isUnknown)){
 await action('app:'+raw.find(isUnknown).id);measure('unknown');
 if(!$('[data-act="chooseProcess"]')||$('[data-act^="block:"]'))throw Error('unsafe rule');
 await action('back')
 }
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
 if(i===9){
 if(!article.textContent.includes('登录时打开 System Good'))throw Error('login controls');
 if($('[data-act="policy:enable_login"]')){
 await action('policy:enable_login');
 if(!modal.open||!$('#detail').textContent.includes('登录'))throw Error('login approval');
 modal.close();
 }
 }
 tested.push(i)}
 window.ipc.postMessage(JSON.stringify({op:'result',ok:true,pages:tested.length,width:innerWidth,height:innerHeight,layouts}))
 }else{
 setInterval(()=>{if(page===0&&!detail&&pos()===0&&$('#period')&&!document.hidden&&!modal.open)render().catch(fail)},15000);
 }
})().catch(fail);
