
"use strict";
(function(){
  const $ = function(s){return document.querySelector(s);};
  const $$ = function(s){return Array.from(document.querySelectorAll(s));};
  const state = {messages:[],evidenceCursor:null,evidenceLoaded:0,evidenceExhausted:false,evidenceIds:[],boundApiKey:null,tenantEpoch:0,activeRequests:new Set(),pendingSalesIdempotencyKey:null,pendingSalesFingerprint:null};
  const keyInput = $("#key");

  function setStatus(selector,value,tone){
    const node=$(selector); if(!node) return;
    node.textContent=String(value||"UNKNOWN");
    node.className="status"+(tone?" "+tone:"");
  }
  function toneFor(value){
    const v=String(value||"").toUpperCase();
    if(["OK","READY","VERIFIED","RECORDED","COMPLETED","PASS"].includes(v)) return "good";
    if(["BLOCK","BLOCKED","FAILED","INVALID","DENY","NO-GO","FALSE"].includes(v)) return "bad";
    return "warn";
  }
  function staleTenantError(){const error=new Error("Odpowiedź odrzucona po zmianie klucza API.");error.code="STALE_TENANT";return error;}
  function showOutput(selector,value){
    const node=$(selector); if(node) node.textContent=typeof value==="string"?value:JSON.stringify(value,null,2);
  }
  function addChat(role,message){
    const log=$("#chat-log"),item=document.createElement("div"),title=document.createElement("strong"),body=document.createElement("p");
    item.className="chat-item";title.textContent=role;body.textContent=String(message);item.append(title,body);log.appendChild(item);
    while(log.children.length>100) log.removeChild(log.firstElementChild);
    log.scrollTop=log.scrollHeight;
  }
  function setView(name,focusContent){
    const valid=["overview","work","evidence","revenue"],view=valid.includes(name)?name:"overview";
    const target=$("[data-panel]").find(function(panel){return panel.dataset.panel===view;});
    $("[data-panel]").forEach(function(panel){panel.hidden=panel.dataset.panel!==view;});
    $("[data-view]").forEach(function(button){button.setAttribute("aria-pressed",button.dataset.view===view?"true":"false");});
    if(focusContent&&target){
      const heading=target.querySelector("h2,h3");
      if(heading){heading.setAttribute("tabindex","-1");heading.focus();}
    }
    if(location.hash!=="#"+view) history.replaceState(null,"","#"+view);
  }
  async function api(path,options){
    const opts=options||{},method=opts.method||"GET",needsAuth=opts.auth!==false,headers={"Accept":"application/json"};
    if(needsAuth){
      const key=keyInput.value.trim();if(!key) throw new Error("Wklej klucz API OLA przed użyciem modułu.");
      if(state.boundApiKey!==null&&state.boundApiKey!==key) resetTenantWorkspace();
      state.boundApiKey=key;
      headers["X-API-Key"]=key;
    }
    if(opts.body!==undefined){headers["Content-Type"]="application/json";}
    if(opts.idempotencyKey) headers["Idempotency-Key"]=opts.idempotencyKey;
    const timeoutValue=Number(opts.timeoutMs);
    const timeoutMs=Number.isFinite(timeoutValue)?Math.max(1000,Math.min(timeoutValue,60000)):15000;
    const controller=new AbortController();
    const requestEpoch=state.tenantEpoch;
    if(needsAuth) state.activeRequests.add(controller);
    const timeout=setTimeout(function(){controller.abort();},timeoutMs);
    let response,data={};
    try{
      response=await fetch(path,{
        method:method,headers:headers,
        body:opts.body===undefined?undefined:JSON.stringify(opts.body),
        signal:controller.signal
      });
      const raw=await response.text();
      if(raw){
        try{data=JSON.parse(raw);}
        catch(_){data={detail:raw.slice(0,2000)};}
      }
    }catch(error){
      if(needsAuth&&requestEpoch!==state.tenantEpoch) throw staleTenantError();
      if(needsAuth) setStatus("#key-status","BŁĄD POŁĄCZENIA","bad");
      if(controller.signal.aborted){
        throw new Error("Przekroczono limit czasu ("+Math.round(timeoutMs/1000)+" s) dla "+path+".");
      }
      throw error;
    }finally{
      clearTimeout(timeout);
      if(needsAuth) state.activeRequests.delete(controller);
    }
    if(needsAuth&&requestEpoch!==state.tenantEpoch) throw staleTenantError();
    if(needsAuth) setStatus("#key-status",response.status===401?"KLUCZ ODRZUCONY":response.ok?"KLUCZ PRZYJĘTY":"API: "+response.status,response.status===401?"bad":response.ok?"good":"warn");
    return {ok:response.ok,status:response.status,data:data};
  }
  async function refreshSystemStatus(){
    setStatus("#health-status","API: SPRAWDZANIE","warn");setStatus("#ready-status","CORE: SPRAWDZANIE","warn");
    try{
      const responses=await Promise.all([api("/health",{auth:false}),api("/readyz",{auth:false})]);
      const health=responses[0],ready=responses[1],h=health.ok?"API: ONLINE":"API: BŁĄD",c=(ready.data.core_status||"UNKNOWN")+" · CORE ONLY";
      setStatus("#health-status",h,health.ok?"good":"bad");setStatus("#ready-status",c,ready.ok?"good":"warn");
      setStatus("#overview-health",h,health.ok?"good":"bad");setStatus("#overview-core",c,ready.ok?"good":(ready.data.core_status==="BLOCKED"?"bad":"warn"));
    }catch(_){
      setStatus("#health-status","API: BRAK POŁĄCZENIA","bad");setStatus("#ready-status","CORE: UNKNOWN","warn");
      setStatus("#overview-health","BRAK POŁĄCZENIA","bad");setStatus("#overview-core","UNKNOWN","warn");
    }
  }
  function busy(ids,value){ids.forEach(function(id){const node=$(id);if(node) node.disabled=value;});}
  function rememberEvidence(ids){
    if(!Array.isArray(ids)) return;
    ids.forEach(function(id){if(typeof id==="string"&&!state.evidenceIds.includes(id)) state.evidenceIds.push(id);});
    $("#run-evidence-count").textContent=String(state.evidenceIds.length);
  }
  async function sendChat(){
    const requestEpoch=state.tenantEpoch;
    const task=$("#input").value.trim();if(!task){$("#input").focus();return;}
    const next=state.messages.concat([{role:"user",content:task}]);busy(["#chat-button","#run-button","#audit-button","#invoice-button","#input","#clear-chat"],true);
    addChat("TY",task);addChat("NINA","Oczekiwanie na odpowiedź…");
    try{
      const result=await api("/chat",{method:"POST",body:{messages:next},timeoutMs:55000}),log=$("#chat-log");
      if(log.lastElementChild&&log.lastElementChild.textContent.includes("Oczekiwanie na odpowiedź")) log.removeChild(log.lastElementChild);
      if(!result.ok){addChat("OLA · BLOKADA",result.data.detail||("HTTP "+result.status));return;}
      const responseStatus=typeof result.data.status==="string"?result.data.status:"UNKNOWN";
      const answer=typeof result.data.message==="string"?result.data.message:
        typeof result.data.reason==="string"?result.data.reason:"NINA nie zwróciła odpowiedzi.";
      if(responseStatus!=="VERIFIED"){
        addChat("NINA · "+responseStatus,answer);
        return;
      }
      state.messages=next.concat([{role:"assistant",content:answer}]).slice(-20);
      addChat("NINA · odpowiedź",answer);
      if($("#input").value.trim()===task) $("#input").value="";
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;
      const log=$("#chat-log");if(log.lastElementChild&&log.lastElementChild.textContent.includes("Oczekiwanie na odpowiedź")) log.removeChild(log.lastElementChild);
      addChat("OLA · BŁĄD",error.message||"Połączenie z NINĄ jest niedostępne.");
    }finally{if(requestEpoch===state.tenantEpoch) busy(["#chat-button","#run-button","#audit-button","#invoice-button","#input","#clear-chat"],false);}
  }
  async function runNina(){
    const requestEpoch=state.tenantEpoch;
    const task=$("#input").value.trim();if(!task){$("#input").focus();return;}
    busy(["#chat-button","#run-button","#audit-button","#invoice-button","#input"],true);setStatus("#runtime-status","RUNNING","warn");
    setStatus("#igor-status","UNKNOWN","warn");setStatus("#gate-status","NOT_APPROVED","warn");$("#run-id").textContent="—";
    try{
      const result=await api("/nina-run",{method:"POST",body:{task:task,requested_tools:["safe_expression"]},timeoutMs:45000});
      showOutput("#run-output",result.data);if(!result.ok){setStatus("#runtime-status","BLOCK","bad");return;}
      const data=result.data,rs=data.status||"UNKNOWN",igor=data.igor&&data.igor.status?data.igor.status:"UNKNOWN";
      const gate=data.status_fields&&data.status_fields.HUMAN_GATE?data.status_fields.HUMAN_GATE:"REVIEW";
      setStatus("#runtime-status",rs,toneFor(rs));setStatus("#igor-status",igor,toneFor(igor));setStatus("#gate-status",gate,toneFor(gate));
      $("#run-id").textContent=data.run_id||"—";rememberEvidence(data.decision_report&&data.decision_report.evidence_ids);
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;setStatus("#runtime-status","UNKNOWN","warn");showOutput("#run-output",error.message||"Nie udało się potwierdzić wyniku.");}
    finally{if(requestEpoch===state.tenantEpoch) busy(["#chat-button","#run-button","#audit-button","#invoice-button","#input"],false);}
  }
  async function runAudit(){
    const requestEpoch=state.tenantEpoch;
    busy(["#chat-button","#run-button","#audit-button","#invoice-button"],true);
    try{
      const result=await api("/audit",{method:"POST",body:{task:"Syntetyczny test kontrolowanego odzyskiwania OLA",scenario:"fault_then_recovery"},timeoutMs:25000});
      showOutput("#audit-output",result.data);if(result.ok) rememberEvidence(result.data.evidence_ids);
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;showOutput("#audit-output",error.message||"Test audytu nie został wykonany.");}
    finally{if(requestEpoch===state.tenantEpoch) busy(["#chat-button","#run-button","#audit-button","#invoice-button"],false);}
  }
  async function runInvoice(){
    const requestEpoch=state.tenantEpoch;
    busy(["#chat-button","#run-button","#audit-button","#invoice-button"],true);
    const invoice={invoice_id:"OLA-SYNTHETIC-DEMO-001",supplier:"SYNTHETIC-DEMO-SUPPLIER",currency:"EUR",net:1000,vat_rate:0.21};
    try{
      const result=await api("/business-invoice-run",{method:"POST",body:{invoice:invoice},timeoutMs:45000});
      showOutput("#invoice-output",result.data);if(result.ok) rememberEvidence(result.data.evidence_ids);
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;showOutput("#invoice-output",error.message||"Przykład faktury nie został wykonany.");}
    finally{if(requestEpoch===state.tenantEpoch) busy(["#chat-button","#run-button","#audit-button","#invoice-button"],false);}
  }
  function newIdempotencyKey(){
    if(!window.crypto||typeof window.crypto.getRandomValues!=="function") return null;
    const bytes=new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;
    const hex=Array.from(bytes,function(value){return value.toString(16).padStart(2,"0");}).join("");
    return hex.slice(0,8)+"-"+hex.slice(8,12)+"-"+hex.slice(12,16)+"-"+hex.slice(16,20)+"-"+hex.slice(20);
  }
  function formatEur(cents){
    const value=(Number(cents)||0)/100;
    try{return new Intl.NumberFormat("pl-BE",{style:"currency",currency:"EUR",maximumFractionDigits:2}).format(value);}
    catch(_){return "€"+value.toFixed(2);}
  }
  function stageName(stage){
    return ({
      IDENTIFIED:"Zidentyfikowana",
      QUALIFIED:"Zakwalifikowana",
      DISCOVERY_READY:"Discovery — blokada",
      NOT_A_FIT:"Poza zakresem"
    })[stage]||"Nieznany etap";
  }
  function salesNextActionLabel(action){
    return ({
      REVIEW_SCOPE_FIT:"Sprawdź dopasowanie do zakresu OLA",
      PREPARE_DISCOVERY_INTERNALLY:"Przygotuj rozmowę wewnętrznie",
      BLOCKED_PENDING_SELLER_AND_INVOICE_CLEARANCE:"Zablokowane: potwierdź sprzedawcę i fakturowanie",
      NO_ACTION:"Brak dalszego działania"
    })[action]||"Wymaga ręcznej oceny";
  }
  function salesCategoryLabels(item){
    const labels={
      segment:{saas:"SaaS / software",agency:"Agencja",fintech:"Fintech",operations:"Operacje / back-office",other:"Inny segment"},
      problem:{agent_evidence:"Dowody działań AI",approval_control:"Kontrola zatwierdzeń",audit_readiness:"Gotowość audytowa",manual_reconciliation:"Ręczne uzgadnianie"},
      workflow:{customer_support:"Obsługa klienta",finance_ops:"Finanse / księgowość",sales_ops:"Operacje sprzedażowe",internal_operations:"Operacje wewnętrzne"}
    };
    return [labels.segment[item.segment]||"Nieznany segment",labels.problem[item.problem]||"Nieznany problem",labels.workflow[item.workflow]||"Nieznany proces"];
  }
  function salesDate(value){
    if(!Number.isSafeInteger(value)||value<0||value>253402300799) return "data nieznana";
    try{
      const date=new Date(value*1000);
      if(!Number.isFinite(date.getTime())) return "data nieznana";
      return new Intl.DateTimeFormat("pl-BE",{dateStyle:"medium",timeStyle:"short"}).format(date);
    }catch(_){return "data nieznana";}
  }
  function renderOpportunity(item){
    const article=document.createElement("article");
    const top=document.createElement("div"),title=document.createElement("strong"),status=document.createElement("span");
    const meta=document.createElement("p"),dates=document.createElement("p"),next=document.createElement("p"),value=document.createElement("div"),actions=document.createElement("div");
    article.className="record";top.className="record-top";title.textContent="Szansa "+String(item.opportunity_id||"").slice(0,8).toUpperCase();
    status.className="status warn";status.textContent=stageName(item.stage);
    meta.className="hint";meta.textContent=salesCategoryLabels(item).join(" · ");
    dates.className="hint";dates.textContent="Dodano: "+salesDate(item.created_at)+" · ostatnia zmiana: "+salesDate(item.updated_at);
    next.className="hint";next.textContent="Następny krok: "+salesNextActionLabel(item.next_action);
    const hasEstimate=item.estimated_value_cents!==null&&item.estimated_value_cents!==undefined;
    value.className="record-hash";value.textContent="Wartość szacunkowa: "+(hasEstimate?formatEur(item.estimated_value_cents):"nie podano")+" · to nie jest przychód";
    top.append(title,status);article.append(top,meta,dates,next,value);actions.className="actions";
    function addStageButton(label,stage){
      const button=document.createElement("button");button.type="button";button.textContent=label;
      button.addEventListener("click",function(){updateOpportunityStage(item.opportunity_id,stage);});
      actions.appendChild(button);
    }
    if(item.stage==="IDENTIFIED"){addStageButton("Zakwalifikuj","QUALIFIED");addStageButton("Poza zakresem","NOT_A_FIT");}
    if(item.stage==="QUALIFIED"){addStageButton("Przygotuj discovery","DISCOVERY_READY");addStageButton("Poza zakresem","NOT_A_FIT");}
    if(item.stage==="DISCOVERY_READY"){
      const gate=document.createElement("span");gate.className="warning";gate.textContent="Dalszy krok zablokowany: najpierw legalny sprzedawca i fakturowanie.";actions.appendChild(gate);
    }
    article.appendChild(actions);return article;
  }
  function setSalesActionsDisabled(value){
    $("#sales-opportunity-list button").forEach(function(button){button.disabled=value;});
  }
  async function loadSalesPipeline(){
    const requestEpoch=state.tenantEpoch;
    busy(["#sales-load-button","#sales-create-button"],true);
    setSalesActionsDisabled(true);
    setStatus("#sales-status","WCZYTYWANIE","warn");
    try{
      const result=await api("/sales/opportunities",{timeoutMs:20000});
      if(!result.ok) throw new Error(result.data.detail||("HTTP "+result.status));
      const data=result.data||{},list=$("#sales-opportunity-list");
      list.replaceChildren();
      const items=Array.isArray(data.opportunities)?data.opportunities:[];
      items.forEach(function(item){list.appendChild(renderOpportunity(item));});
      if(!items.length){const empty=document.createElement("p");empty.className="hint";empty.textContent="Lejek jest pusty. Nie dodano jeszcze żadnych pseudonimowych szans.";list.appendChild(empty);}
      $("#sales-count").textContent=String(data.open_count===undefined?"—":data.open_count);
      $("#sales-value").textContent=data.pipeline_value_status==="NOT_ESTIMATED"?"NIE OSZACOWANO":formatEur(data.pipeline_value_cents);
      $("#sales-estimate-count").textContent="Oszacowane: "+String(data.pipeline_estimated_count||0)+" · bez kwoty: "+String(data.pipeline_unestimated_count||0);
      $("#sales-revenue").textContent=data.verified_revenue_status==="NOT_LINKED"?"NIEPOWIĄZANE":formatEur(data.verified_revenue_cents);
      setStatus("#sales-status","LEJEK WCZYTANY","good");
      return true;
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;
      setStatus("#sales-status","BŁĄD ODCZYTU","bad");
      showOutput("#sales-opportunity-list",error.message||"Nie udało się wczytać lejka.");
      return false;
    }finally{if(requestEpoch===state.tenantEpoch){busy(["#sales-load-button","#sales-create-button"],false);setSalesActionsDisabled(false);}}
  }
  function parseSalesEstimate(raw){
    if(raw==="") return {valid:true,cents:null};
    const match=/^([0-9]+)(?:\.([0-9]{1,2}))?$/.exec(raw);
    if(!match) return {valid:false,cents:null};
    const euros=Number(match[1]);
    const fractional=Number((match[2]||"").padEnd(2,"0"));
    const cents=euros*100+fractional;
    const valid=Number.isSafeInteger(cents)&&cents>=0&&cents<=100000000;
    return {valid:valid,cents:valid?cents:null};
  }
  async function createSalesOpportunity(event){
    event.preventDefault();
    const requestEpoch=state.tenantEpoch;
    const raw=$("#sales-estimate").value.trim();
    const parsedEstimate=parseSalesEstimate(raw);
    if(!parsedEstimate.valid){
      setStatus("#sales-status","NIEPRAWIDŁOWA KWOTA","bad");
      showOutput("#sales-opportunity-list","Podaj kwotę w EUR z maksymalnie dwoma miejscami po przecinku, od 0 do 1 000 000.");
      return;
    }
    const estimated=parsedEstimate.cents;
    const body={
      segment:$("#sales-segment").value,
      problem:$("#sales-problem").value,
      workflow:$("#sales-workflow").value,
      estimated_value_cents:estimated
    };
    const fingerprint=JSON.stringify(body);
    if(state.pendingSalesFingerprint!==fingerprint||!state.pendingSalesIdempotencyKey){
      const generatedKey=newIdempotencyKey();
      if(!generatedKey){
        setStatus("#sales-status","BRAK BEZPIECZNEGO GENERATORA KLUCZA","bad");
        showOutput("#sales-opportunity-list","Ta przeglądarka nie udostępnia bezpiecznego generatora identyfikatorów. Zapis został wstrzymany.");
        return;
      }
      state.pendingSalesFingerprint=fingerprint;
      state.pendingSalesIdempotencyKey=generatedKey;
    }
    busy(["#sales-load-button","#sales-create-button"],true);
    setSalesActionsDisabled(true);
    setStatus("#sales-status","ZAPISYWANIE","warn");
    try{
      const result=await api("/sales/opportunities",{
        method:"POST",timeoutMs:20000,body:body,
        idempotencyKey:state.pendingSalesIdempotencyKey
      });
      if(!result.ok) throw new Error(result.data.detail||("HTTP "+result.status));
      const refreshed=await loadSalesPipeline();
      if(requestEpoch!==state.tenantEpoch) return;
      if(refreshed){
        $("#sales-estimate").value="";
        state.pendingSalesIdempotencyKey=null;
        state.pendingSalesFingerprint=null;
      }
      setStatus(
        "#sales-status",
        refreshed
          ? (result.data.deduplicated?"ZAPIS JUŻ ISTNIAŁ":"SZANSA ZAPISANA")
          : "ZAPISANO · PONÓW ODŚWIEŻENIE BEZ DUPLIKATU",
        refreshed?"good":"warn"
      );
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;
      setStatus("#sales-status","BŁĄD ZAPISU — PONÓW BEZ ZMIANY DANYCH","bad");
      showOutput("#sales-opportunity-list",error.message||"Nie udało się zapisać szansy.");
    }finally{if(requestEpoch===state.tenantEpoch){busy(["#sales-load-button","#sales-create-button"],false);setSalesActionsDisabled(false);}}
  }
  async function updateOpportunityStage(opportunityId,stage){
    const requestEpoch=state.tenantEpoch;
    busy(["#sales-load-button","#sales-create-button"],true);
    setSalesActionsDisabled(true);
    setStatus("#sales-status","AKTUALIZACJA ETAPU","warn");
    try{
      const result=await api("/sales/opportunities/"+encodeURIComponent(opportunityId),{
        method:"PATCH",timeoutMs:20000,body:{stage:stage}
      });
      if(!result.ok) throw new Error(result.data.detail||("HTTP "+result.status));
      const refreshed=await loadSalesPipeline();
      if(requestEpoch!==state.tenantEpoch) return;
      setStatus(
        "#sales-status",
        refreshed?"ETAP ZAKTUALIZOWANY":"ETAP ZAPISANY · NIE UDAŁO SIĘ ODŚWIEŻYĆ",
        refreshed?"good":"warn"
      );
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;setStatus("#sales-status","ZMIANA ZABLOKOWANA","bad");showOutput("#sales-opportunity-list",error.message||"Zmiana etapu została zablokowana.");}
    finally{if(requestEpoch===state.tenantEpoch){busy(["#sales-load-button","#sales-create-button"],false);setSalesActionsDisabled(false);}}
  }
  async function verifyEvidence(){
    const requestEpoch=state.tenantEpoch;
    setStatus("#chain-status","SPRAWDZANIE","warn");setStatus("#overview-evidence","SPRAWDZANIE","warn");busy(["#verify-button"],true);
    try{
      const result=await api("/evidence/verify",{timeoutMs:20000}),data=result.data,integrity=data.integrity||"UNKNOWN";
      setStatus("#chain-status",integrity,toneFor(integrity));setStatus("#overview-evidence",integrity,toneFor(integrity));
      $("#chain-count").textContent=String(data.record_count===undefined?"—":data.record_count);$("#chain-tip").textContent=data.tip_hash||"—";showOutput("#verify-output",data);
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;setStatus("#chain-status","UNKNOWN","warn");setStatus("#overview-evidence","UNKNOWN","warn");showOutput("#verify-output",error.message||"Weryfikacja nie powiodła się.");}
    finally{if(requestEpoch===state.tenantEpoch) busy(["#verify-button"],false);}
  }
  function renderRecord(record){
    const article=document.createElement("article"),top=document.createElement("div"),title=document.createElement("strong"),seq=document.createElement("small");
    const hash=document.createElement("div"),details=document.createElement("details"),summary=document.createElement("summary"),pre=document.createElement("pre");
    article.className="record";top.className="record-top";title.textContent=record.record_type||"UNKNOWN";seq.textContent="SEQ "+String(record.seq);
    hash.className="record-hash";hash.textContent="SHA-256 · "+String(record.record_hash||"UNKNOWN");summary.textContent="Pokaż payload";
    pre.textContent=JSON.stringify(record.payload||{},null,2);details.append(summary,pre);top.append(title,seq);article.append(top,hash,details);return article;
  }
  async function loadEvidence(reset){
    const requestEpoch=state.tenantEpoch;
    if(reset){state.evidenceCursor=null;state.evidenceLoaded=0;state.evidenceExhausted=false;$("#evidence-list").replaceChildren();}
    busy(["#evidence-button","#load-more-button"],true);const params=new URLSearchParams();params.set("limit","20");
    if(state.evidenceCursor!==null) params.set("before_seq",String(state.evidenceCursor));
    try{
      const result=await api("/evidence?"+params.toString(),{timeoutMs:20000});if(!result.ok){showOutput("#verify-output",result.data);return;}
      const records=Array.isArray(result.data.records)?result.data.records:[];
      records.forEach(function(record){$("#evidence-list").appendChild(renderRecord(record));});
      state.evidenceLoaded+=records.length;$("#loaded-count").textContent=String(state.evidenceLoaded);
      if(records.length){state.evidenceCursor=records[records.length-1].seq;$("#evidence-cursor").textContent=String(state.evidenceCursor);}
      state.evidenceExhausted=records.length<20;$("#load-more-button").disabled=state.evidenceExhausted;
      if(state.evidenceLoaded===0){const empty=document.createElement("p");empty.className="hint";empty.textContent="Brak rekordów Evidence dla tego tenant-a.";$("#evidence-list").appendChild(empty);}
    }catch(error){
      if(error&&error.code==="STALE_TENANT") return;showOutput("#verify-output",error.message||"Nie udało się wczytać rejestru.");}
    finally{if(requestEpoch===state.tenantEpoch){$("#evidence-button").disabled=false;$("#load-more-button").disabled=state.evidenceExhausted;}}
  }
  $$("[data-view]").forEach(function(button){button.addEventListener("click",function(){setView(button.dataset.view);});});
  $$("[data-go]").forEach(function(button){button.addEventListener("click",function(){setView(button.dataset.go,true);});});
  $("#input").addEventListener("keydown",function(event){if(event.key==="Enter"&&(event.ctrlKey||event.metaKey)){event.preventDefault();sendChat();}});
  $("#chat-button").addEventListener("click",sendChat);$("#run-button").addEventListener("click",runNina);
  $("#audit-button").addEventListener("click",runAudit);$("#invoice-button").addEventListener("click",runInvoice);
  $("#verify-button").addEventListener("click",verifyEvidence);$("#evidence-button").addEventListener("click",function(){loadEvidence(true);});
  $("#load-more-button").addEventListener("click",function(){loadEvidence(false);});
  $("#refresh-status").addEventListener("click",refreshSystemStatus);$("#refresh-overview").addEventListener("click",refreshSystemStatus);
  function resetTenantWorkspace(){
    state.tenantEpoch+=1;
    state.activeRequests.forEach(function(controller){controller.abort();});
    state.activeRequests.clear();
    busy(["#chat-button","#run-button","#audit-button","#invoice-button","#input","#clear-chat","#verify-button","#evidence-button","#load-more-button","#sales-load-button","#sales-create-button"],false);
    setSalesActionsDisabled(false);
    state.messages=[];
    state.evidenceCursor=null;
    state.evidenceLoaded=0;
    state.evidenceExhausted=false;
    state.evidenceIds=[];
    state.boundApiKey=null;
    state.pendingSalesIdempotencyKey=null;
    state.pendingSalesFingerprint=null;
    ["#chat-log","#evidence-list"].forEach(function(selector){const node=$(selector);if(node) node.replaceChildren();});
    ["#run-output","#audit-output","#invoice-output","#verify-output"].forEach(function(selector){showOutput(selector,"");});
    [
      ["#runtime-status","NOT_RUN","warn"],["#igor-status","UNKNOWN","warn"],
      ["#gate-status","NOT_APPROVED","warn"],["#chain-status","UNKNOWN","warn"],
      ["#overview-evidence","UNKNOWN","warn"],["#sales-status","NIE WCZYTANO","warn"],
      ["#key-status","KLUCZ NIEZWERYFIKOWANY","warn"]
    ].forEach(function(item){setStatus(item[0],item[1],item[2]);});
    [
      ["#run-id","—"],["#run-evidence-count","0"],["#chain-count","—"],["#chain-tip","—"],
      ["#loaded-count","0"],["#evidence-cursor","—"],["#sales-count","—"],
      ["#sales-value","—"],["#sales-estimate-count","—"],["#sales-revenue","—"]
    ].forEach(function(item){const node=$(item[0]);if(node) node.textContent=item[1];});
    $("#input").value="";
    $("#sales-estimate").value="";
    $("#load-more-button").disabled=true;
    $("#sales-opportunity-list").textContent="Dane poprzedniego tenant-a zostały wyczyszczone. Wczytaj lejek dla aktualnego klucza.";
  }
  $("#clear-key").addEventListener("click",function(){keyInput.value="";resetTenantWorkspace();keyInput.focus();});
  keyInput.addEventListener("input",function(){if(state.boundApiKey!==null&&keyInput.value.trim()!==state.boundApiKey) resetTenantWorkspace();});
  $("#sales-form").addEventListener("submit",createSalesOpportunity);$("#sales-load-button").addEventListener("click",loadSalesPipeline);
  $("#clear-chat").addEventListener("click",function(){state.messages=[];$("#chat-log").replaceChildren();addChat("OLA","Historia rozmowy została wyczyszczona w tej karcie.");});
  window.addEventListener("hashchange",function(){setView(location.hash.slice(1));});
  window.addEventListener("pagehide",function(){keyInput.value="";resetTenantWorkspace();});
  window.addEventListener("beforeunload",function(){keyInput.value="";});
  setView(location.hash.slice(1)||(location.pathname==="/revenue"?"revenue":"overview"));refreshSystemStatus();
})();
