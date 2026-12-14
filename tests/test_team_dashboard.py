"""Unified OLA workspace keeps authenticated API boundaries and safe DOM updates."""
from html.parser import HTMLParser
import re
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

from app.main import app


class DashboardParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.attributes_by_id = {}
        self.text_by_id = {}
        self._active_text_id = None
        self.scripts = []
        self.script_sources = []
        self.in_script = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("id"):
            self.ids.add(attrs["id"])
            self.attributes_by_id[attrs["id"]] = attrs
        if tag == "strong" and attrs.get("id"):
            self._active_text_id = attrs["id"]
        if tag == "script":
            self.in_script = True
            if attrs.get("src"):
                self.script_sources.append(attrs["src"])

    def handle_endtag(self, tag):
        if tag == "strong":
            self._active_text_id = None
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self._active_text_id is not None:
            current = self.text_by_id.get(self._active_text_id, "")
            self.text_by_id[self._active_text_id] = current + data
        if self.in_script:
            self.scripts.append(data)


def _dashboard():
    client = TestClient(app)
    html = client.get("/").text
    parsed = DashboardParser()
    parsed.feed(html)
    scripts = list(parsed.scripts)
    for source in parsed.script_sources:
        response = client.get(source)
        assert response.status_code == 200, source
        assert response.headers["content-type"].startswith("application/javascript")
        scripts.append(response.text)
    return html, parsed, "\n".join(scripts)


def test_dashboard_is_the_unified_ola_surface_and_starts_unverified():
    html, parsed, _ = _dashboard()
    assert "OLA di-OS | Centrum dowodzenia" in html
    assert "PRODUKCJA NIEPOTWIERDZONA" in html
    assert "Niezależna weryfikacja" in html
    for element_id, expected_text, expected_class in (
        ("runtime-status", "NOT_RUN", "status"),
        ("igor-status", "UNKNOWN", "status"),
        ("gate-status", "NOT_APPROVED", "warn"),
    ):
        assert parsed.text_by_id[element_id].strip() == expected_text
        classes = parsed.attributes_by_id[element_id].get("class", "").split()
        assert expected_class in classes


def test_dashboard_uses_authenticated_api_and_exposes_one_module_for_each_workflow():
    html, parsed, script = _dashboard()
    expected_ids = {
        "key", "input", "run-button", "chat-button", "evidence-button",
        "runtime-status", "igor-status", "gate-status", "run-id",
        "audit-button", "invoice-button", "verify-button",
        "sales-form", "sales-create-button", "sales-load-button", "sales-opportunity-list", "sales-status",
    }
    assert expected_ids <= parsed.ids
    assert 'api("/chat"' in script
    assert 'api("/nina-run"' in script
    assert 'api("/audit"' in script
    assert 'api("/business-invoice-run"' in script
    assert 'api("/evidence?' in script
    assert 'api("/evidence/verify"' in script
    assert 'headers["X-API-Key"]' in script
    assert "textContent" in script
    assert "innerHTML" not in script
    assert "localStorage" not in script
    assert "sessionStorage" not in script
    assert "/nina-workflow" not in script
    assert "/nina-autogpt" not in script
    assert "/approve" not in script
    assert "fetch(" in script
    assert "READY_NOT_SENT" in html
    assert "skonfigurowanego OpenAI API" in html
    assert 'responseStatus!=="VERIFIED"' in script
    assert 'addChat("NINA · "+responseStatus,answer)' in script
    assert 'addChat("NINA · odpowiedź",answer)' in script


def test_dashboard_keeps_human_gate_as_review_not_automatic_approval():
    html, _, _ = _dashboard()
    assert 'id="evidence-button"' in html
    assert "wymagają tożsamości operatora i MFA" in html
    assert "APPROVED_FOR_REVIEW_ONLY" not in html
    assert "NOT_APPROVED" in html


def test_dashboard_javascript_parses_with_node():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is unavailable; browser syntax check is delegated to CI runtime")
    _, _, script = _dashboard()
    result = subprocess.run(
        [node, "--check", "-"],
        input=script,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr

def test_dashboard_bounds_api_waits_and_allows_operator_to_clear_api_key():
    html, _, script = _dashboard()

    assert 'id="clear-key"' in html
    assert 'new AbortController()' in script
    assert "controller.signal" in script
    assert "clearTimeout(timeout)" in script
    assert "Przekroczono limit czasu" in script
    assert 'timeoutMs:55000' in script
    assert '$("#clear-key").addEventListener("click"' in script
    assert 'keyInput.value="";' in script
    assert 'if($("#input").value.trim()===task) $("#input").value="";' in script

def test_dashboard_connects_the_pseudonymous_sales_pipeline_without_contact_fields():
    html, parsed, script = _dashboard()
    assert {
        "sales-count", "sales-value", "sales-revenue", "sales-segment",
        "sales-problem", "sales-workflow", "sales-estimate", "sales-form",
    } <= parsed.ids
    assert 'api("/sales/opportunities"' in script
    assert 'method:"PATCH"' in script
    assert "Przychód powiązany z płatnościami" in html
    assert "NIEPOWIĄZANE" in script
    assert "nie wysyła ofert" in html
    assert "Nie wpisuj nazwy firmy ani osoby" in html
    assert "DISCOVERY_READY" in script
    assert "localStorage" not in script
    assert "sessionStorage" not in script

def test_dashboard_clears_all_tenant_state_and_aborts_requests_on_key_change():
    html, _, script = _dashboard()
    assert "tenantEpoch" in script
    assert "activeRequests" in script
    assert "controller.abort()" in script
    assert "resetTenantWorkspace()" in script
    assert 'keyInput.addEventListener("input"' in script
    assert '["#chat-log","#evidence-list"]' in script
    assert '["#run-output","#audit-output","#invoice-output","#verify-output"]' in script
    assert "Odpowiedź odrzucona po zmianie klucza API" in script
    assert "select:focus-visible" in TestClient(app).get("/assets/ola.css").text

def test_dashboard_html_has_unique_ids_labelled_controls_and_explicit_button_types():
    html, _, _ = _dashboard()
    ids = re.findall(r'\bid="([^"]+)"', html)
    assert len(ids) == len(set(ids)), "duplicate HTML id found"

    labels = set(re.findall(r'<label\b[^>]*\bfor="([^"]+)"', html))
    controls = re.findall(r'<(?:input|select|textarea)\b([^>]*)>', html)
    control_ids = []
    for attrs in controls:
        match = re.search(r'\bid="([^"]+)"', attrs)
        assert match is not None, f"form control missing id: {attrs}"
        control_ids.append(match.group(1))
    assert set(control_ids) <= labels, "form control missing an associated label"

    for attrs in re.findall(r'<button\b([^>]*)>', html):
        assert re.search(r'\btype="(?:button|submit|reset)"', attrs), \
            f"button missing explicit type: {attrs}"


def test_dashboard_has_mobile_layout_and_keyboard_focus_for_all_form_controls():
    html, _, _ = _dashboard()
    assert '<meta name="viewport"' in html
    css_response = TestClient(app).get("/assets/ola.css")
    assert css_response.status_code == 200
    assert css_response.headers["content-type"].startswith("text/css")
    css = css_response.text
    assert "@media(max-width:850px)" in css
    assert "@media(max-width:520px)" in css
    assert "select:focus-visible" in css
    assert "prefers-reduced-motion" in css or "animation:" not in css

def test_dashboard_retries_sales_create_with_stable_idempotency_key():
    html, _, script = _dashboard()
    assert 'headers["Idempotency-Key"]' in script
    assert "pendingSalesIdempotencyKey" in script
    assert "pendingSalesFingerprint" in script
    assert "newIdempotencyKey()" in script
    assert 'idempotencyKey:state.pendingSalesIdempotencyKey' in script
    assert 'result.data.deduplicated?"ZAPIS JUŻ ISTNIAŁ":"SZANSA ZAPISANA"' in script

def test_dashboard_retains_the_same_idempotency_key_until_refresh_completes():
    _, _, script = _dashboard()
    create_start = script.index("async function createSalesOpportunity")
    create_end = script.index("async function updateOpportunityStage", create_start)
    create_fn = script[create_start:create_end]
    assert create_fn.index("const refreshed=await loadSalesPipeline()") < create_fn.index("state.pendingSalesIdempotencyKey=null")
    assert create_fn.index("if(refreshed){") < create_fn.index("state.pendingSalesIdempotencyKey=null")
    assert "PONÓW ODŚWIEŻENIE BEZ DUPLIKATU" in create_fn

def test_dashboard_guards_every_async_handler_with_the_current_tenant_epoch():
    _, _, script = _dashboard()
    names = [
        "sendChat", "runNina", "runAudit", "runInvoice", "loadSalesPipeline",
        "createSalesOpportunity", "updateOpportunityStage", "verifyEvidence",
        "loadEvidence",
    ]
    for index, name in enumerate(names):
        start = script.index(f"async function {name}(")
        later = [
            script.find(f"async function {other}(", start + 1)
            for other in names
            if other != name and script.find(f"async function {other}(", start + 1) >= 0
        ]
        end = min(later) if later else len(script)
        block = script[start:end]
        assert "const requestEpoch=state.tenantEpoch;" in block, name
        assert "requestEpoch===state.tenantEpoch" in block, name
        assert 'error.code==="STALE_TENANT"' in block, name
    assert "state.messages=next.concat([{role:\"assistant\",content:answer}]).slice(-20);" in script
    assert "while(log.children.length>100)" in script
    assert 'window.addEventListener("pagehide"' in script
    assert 'busy(["#chat-button","#run-button","#audit-button","#invoice-button","#input","#clear-chat"],true)' in script

def test_dashboard_uses_only_same_origin_external_assets_under_strict_csp():
    html, parsed, _ = _dashboard()
    assert parsed.script_sources == ["/assets/ola.js"]
    assert '<script src="/assets/ola.js" defer></script>' in html
    assert '<link rel="stylesheet" href="/assets/ola.css">' in html
    assert "<script>" not in html
    assert "<style>" not in html
    assert ' style="' not in html
    response = TestClient(app).get("/")
    policy = response.headers["content-security-policy"]
    assert "script-src 'self'" in policy
    assert "style-src 'self'" in policy
    assert "unsafe-inline" not in policy

def test_legacy_revenue_route_opens_the_product_sales_view_by_default():
    _, _, script = _dashboard()
    assert 'location.pathname==="/revenue"?"revenue":"overview"' in script
    assert 'setView(location.hash.slice(1)||(location.pathname==="/revenue"?"revenue":"overview"))' in script

def test_sales_pipeline_cards_use_polish_labels_and_show_created_and_updated_dates():
    _, _, script = _dashboard()
    assert "function salesCategoryLabels(item)" in script
    assert 'agent_evidence:"Dowody działań AI"' in script
    assert 'approval_control:"Kontrola zatwierdzeń"' in script
    assert 'customer_support:"Obsługa klienta"' in script
    assert "function salesNextActionLabel(action)" in script
    assert 'REVIEW_SCOPE_FIT:"Sprawdź dopasowanie do zakresu OLA"' in script
    assert 'BLOCKED_PENDING_SELLER_AND_INVOICE_CLEARANCE:"Zablokowane: potwierdź sprzedawcę i fakturowanie"' in script
    assert "function salesDate(value)" in script
    assert 'Dodano: "+salesDate(item.created_at)' in script
    assert 'ostatnia zmiana: "+salesDate(item.updated_at)' in script
    assert 'item.estimated_value_cents!==undefined' in script

def test_dashboard_renders_api_data_as_text_without_unsafe_html_sinks():
    _, _, script = _dashboard()
    assert "textContent" in script
    for unsafe_sink in (
        "innerHTML", "outerHTML", "insertAdjacentHTML",
        "document.write", "eval(", "new Function(",
    ):
        assert unsafe_sink not in script
    assert "JSON.stringify(record.payload||{},null,2)" in script

def test_sales_stage_badge_is_short_and_mobile_record_headers_can_wrap():
    _, _, script = _dashboard()
    assert 'DISCOVERY_READY:"Discovery — blokada"' in script
    css = TestClient(app).get("/assets/ola.css").text
    assert ".record-top{display:flex;flex-wrap:wrap;" in css
    assert "max-width:100%;overflow-wrap:anywhere" in css

def test_dashboard_has_keyboard_skip_link_to_main_content():
    html, _, _ = _dashboard()
    assert '<a class="skip-link" href="#main-content">Przejdź do głównej treści</a>' in html
    assert '<main id="main-content">' in html
    css = TestClient(app).get("/assets/ola.css").text
    assert ".skip-link:focus" in css

def test_nina_chat_supports_control_enter_and_meta_enter_shortcut():
    html, _, script = _dashboard()
    assert "Ctrl+Enter (Windows/Linux) lub Cmd+Enter (Mac)" in html
    assert '$("#input").addEventListener("keydown"' in script
    assert 'event.key==="Enter"&&(event.ctrlKey||event.metaKey)' in script
    assert "event.preventDefault();sendChat();" in script

def test_data_go_navigation_moves_focus_to_the_new_panel_heading():
    _, _, script = _dashboard()
    html = TestClient(app).get("/").text
    assert "function setView(name,focusContent)" in script
    assert 'setView(button.dataset.go,true)' in script
    assert 'heading.setAttribute("tabindex","-1");heading.focus();' in script
    for target in ("overview", "work", "evidence", "revenue"):
        assert f'aria-controls="panel-{target}"' in html

def test_sales_pipeline_distinguishes_unestimated_opportunities_from_zero_value():
    _, _, script = _dashboard()
    assert 'data.pipeline_value_status==="NOT_ESTIMATED"?"NIE OSZACOWANO":formatEur(data.pipeline_value_cents)' in script
    assert 'id="sales-estimate-count"' in TestClient(app).get("/").text
    assert 'data.pipeline_estimated_count||0' in script
    assert 'data.pipeline_unestimated_count||0' in script

def test_idempotency_key_generation_requires_web_crypto_and_has_no_weak_fallback():
    _, _, script = _dashboard()
    start = script.index("function newIdempotencyKey")
    end = script.index("function formatEur", start)
    generator = script[start:end]
    assert 'window.crypto.getRandomValues(bytes)' in generator
    assert "Math.random" not in generator
    assert 'return null' in generator
    create_start = script.index("async function createSalesOpportunity")
    create_end = script.index("async function updateOpportunityStage", create_start)
    create = script[create_start:create_end]
    assert 'if(!generatedKey)' in create
    assert 'Zapis został wstrzymany' in create

def test_dashboard_converts_euro_estimates_to_cents_without_rounding():
    _, _, script = _dashboard()
    assert 'step="0.01"' in TestClient(app).get("/").text
    assert "function parseSalesEstimate(raw)" in script
    assert 'const match=/^([0-9]+)(?:\\.([0-9]{1,2}))?$/.exec(raw);' in script
    assert 'Number((match[2]||"").padEnd(2,"0"))' in script
    assert "Math.round(Number(raw)*100)" not in script
    assert "Podaj kwotę w EUR z maksymalnie dwoma miejscami po przecinku" in script


def test_sales_estimate_parser_uses_exact_cents_and_rejects_bad_precision():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is unavailable; JavaScript syntax is tested separately")
    _, _, script = _dashboard()
    start = script.index("function parseSalesEstimate(raw)")
    end = script.index("async function createSalesOpportunity", start)
    parser = script[start:end]
    assertions = r"""
const assert = require("node:assert/strict");
assert.deepEqual(parseSalesEstimate(""), {valid:true,cents:null});
assert.deepEqual(parseSalesEstimate("0"), {valid:true,cents:0});
assert.deepEqual(parseSalesEstimate("49.99"), {valid:true,cents:4999});
assert.deepEqual(parseSalesEstimate("1.5"), {valid:true,cents:150});
assert.deepEqual(parseSalesEstimate("1000000.00"), {valid:true,cents:100000000});
for (const value of ["1.234", "-1", "1e2", "1000000.01", "abc", ".50"]) {
  assert.deepEqual(parseSalesEstimate(value), {valid:false,cents:null}, value);
}
"""
    result = subprocess.run(
        [node, "-e", parser + assertions],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr

def test_sales_pipeline_disables_existing_card_actions_during_refresh():
    _, _, script = _dashboard()
    start = script.index("async function loadSalesPipeline")
    end = script.index("async function createSalesOpportunity", start)
    load = script[start:end]
    assert "setSalesActionsDisabled(true);" in load
    assert "setSalesActionsDisabled(false);" in load
    assert "requestEpoch===state.tenantEpoch" in load
