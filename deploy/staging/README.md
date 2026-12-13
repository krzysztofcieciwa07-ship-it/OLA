# OLA — lokalne staging i odtworzenie Evidence

To jest rzeczywisty test kontenera Docker, ale **nie publiczne wdrożenie**. Listener jest ograniczony do `127.0.0.1:18080`. Test używa syntetycznego tenanta i tymczasowego wolumenu.

## Uruchomienie

Wymagane: Docker Engine + Compose v2, Python 3.12+, Git.

```bash
export OLA_RUNTIME_COMMIT="$(git rev-parse HEAD)"
export OLA_API_KEY_PEPPER="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export OLA_AGENT_WORKER_CHANNEL_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export OLA_EVIDENCE_V4_ACTIVE_KEY_ID="staging-local-ephemeral"
export OLA_EVIDENCE_V4_KEYRING_JSON="$(python -c 'import base64,json,secrets; print(json.dumps({"staging-local-ephemeral":base64.b64encode(secrets.token_bytes(32)).decode()}))')"
python scripts/staging_rehearsal.py
unset OLA_API_KEY_PEPPER OLA_AGENT_WORKER_CHANNEL_KEY OLA_EVIDENCE_V4_KEYRING_JSON OLA_EVIDENCE_V4_ACTIVE_KEY_ID
```

Pepper i klucz V4 są jednorazowe, losowe i przeznaczone wyłącznie do lokalnego stagingu; nie trafiają do artefaktu. Nie używaj ich w produkcji. Skrypt sprawdza czysty checkout, dokładny SHA, build-info w obrazie, /readyz, auth 401, syntetyczny audit, pełny hash-chain, blokadę mutacji, restart, backup SQLite do snapshotu, restore do osobnej bazy, integrity_check i stabilność health przez 12 sekund. Wynik PASS powstaje dopiero po poprawnym usunięciu testowego wolumenu.

## Granice

`READY` oznacza wyłącznie gotowość lokalnego CORE. `system_acceptance` pozostaje `NOT_VERIFIED`. Nie jest to dowód TLS/public DNS, hostingu produkcyjnego, zewnętrznego backupu, MFA, monitoringu SLO, rollbacku produkcji ani realnego obciążenia klientów.

## Izolowany worker agentów

Compose uruchamia osobny `ola-agent-worker` na prywatnej sieci Docker `internal: true`, bez publikowanego portu i bez wolumenu Evidence. API oraz płatny worker są nadzorcami i mają dostęp do prywatnej sieci; sam agent-worker nie ma sieci domyślnej/Internetu. Worker działa jako UID 10001, z read-only rootfs, bez capabilities, no-new-privileges, limitem 384 MiB RAM, 0.5 CPU i 32 PID. Każda rola uruchamiana jest w nowym procesie potomnym z limitem CPU, pamięci, plików i czasu. Kontener workera nie używa Docker `init: true`, aby Uvicorn był PID 1. Przy `OLA_AGENT_WORKER_PROCESS=1` proces Uvicorna ustawia Linux `PR_SET_DUMPABLE=0` już podczas importu aplikacji, przed przyjęciem żądań; powtarza kontrolę przy health checku i przed spawnem potomka. Brak tej ochrony blokuje start lub wykonanie.

Worker nie dostaje tenant ID, poświadczeń bazy, kluczy Evidence, API key pepper, Stripe ani klucza LLM. Otrzymuje wyłącznie dedykowany klucz kanału, ograniczony JSON zadania, kontekst i allowlistę capabilities. Klucz kanału jest unikalny dla tej próby i musi mieć 32 bajty losowego materiału (64 znaki hex). Proces workera generuje UUID instancji przy starcie; podpisany health challenge przekazuje go nadzorcy, a każde role request/response jest z nim związane. Żądanie podpisane dla poprzedniego procesu zostanie odrzucone po restarcie, nawet po wyczyszczeniu pamięci replay cache. Podpisana odpowiedź wiąże także digest całej znormalizowanej listy wcześniejszych agentów (nie tylko ostatniego wyniku), wykorzystywanej przez agregację `multi_agent`. Weryfikator wewnętrzny i niezależny odtwarzają tę listę z wcześniejszych uporządkowanych rekordów Evidence i samodzielnie porównują canonical digest z podpisaną odpowiedzią; replay korzysta z tej samej weryfikacji przebiegu.

Staging wykonuje rzeczywisty sześciu-agentowy przepływ `/nina-run` z trybem `isolated_worker`, a następnie uruchamia niezależny `scripts/verify_agent_runtime.py`. Testuje również konfigurację i stan kontenera Dockera: exactly one active `/tmp` tmpfs z wymaganymi opcjami, brak mountów danych i publikowanych portów, brak trybu privileged, brak host PID/IPC/UTS/user namespace, współdzielenia cgroup namespace i device passthrough, sieć wewnętrzną, UID, read-only, cap-drop, no-new-privileges, limity zasobów oraz odrzucenie przez proces o tym samym UID odczytu `/proc/1/environ`. Supervisor żąda `Accept-Encoding: identity`, odrzuca skompresowane odpowiedzi i egzekwuje limit 1 KiB / 16 KiB na surowe bajty body przed dekodowaniem JSON; strumień czyta w kawałkach 4 KiB. Ma też budżet czasu 4 s / 10 s, a timeout HTTP ogranicza pojedyncze oczekiwanie na dane.

**Granica:** role są osobnymi procesami w jednym kontenerze worker, a nie osobnymi kontenerami/VM. Procesy nie są niezależnymi domenami zaufania wobec siebie. Kontener worker jest granicą oddzielającą je od OLA API, Evidence DB i płatności. Równoległy `/nina-workflow`/DAG jest blokowany, chyba że jawnie wybrano `OLA_AGENT_EXECUTION_MODE=in_process`, do czasu dostarczenia osobnego adaptera; starsze joby real Ollama, IGOR i provenance przypięte do `in_process` są testami kompatybilności, nie dowodami izolacji. `PASS` w tym stagingu nie jest produkcyjną akceptacją ani atestacją.
