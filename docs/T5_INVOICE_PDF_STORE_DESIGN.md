# T5 — projekt bezpiecznego magazynu oryginalnych faktur PDF

**Status:** PROPOSAL — wymaga zatwierdzenia właściciela przed implementacją  
**Zakres:** projekt architektury i kontraktów; bez kodu produkcyjnego, migracji, endpointów, konfiguracji KMS lub zmian sekretów  
**Powiązanie:** OLA DI-OS T5; docelowe użycie przez T6 invoice.verify

## 1. Decyzja architektoniczna

Oryginalny PDF nie może być przechowywany w `CheckoutOrder.task`, `CheckoutExecutionJob.task`, `StripeEvent`, logach, telemetryce ani jawnym JSON Evidence.

Proponowany podział:

1. Prywatny, wersjonowany magazyn obiektowy przechowuje zaszyfrowane bajty PDF.
2. Relacyjna baza OLA przechowuje wyłącznie metadane dokumentu, identyfikatory wersji obiektu, digesty, status retencji i referencje do klucza.
3. KMS/HSM przechowuje klucz główny i opakowuje losowy klucz danych (DEK) dla każdej wersji dokumentu.
4. Evidence zapisuje tylko zaufane metadane i powiązania kryptograficzne. Nigdy nie zapisuje PDF, ekstrakcji tekstu, promptu ani pełnego `task`.
5. Worker fakturowy dostaje jedynie referencję dokumentu w zleceniu. Oryginalne bajty i tekst ekstrakcji pobiera przez wewnętrzny, tenant-scoped interfejs i przetwarza w pamięci.

Nie zakładamy dostępności konkretnego dostawcy storage, KMS, regionu ani HSM. Wybór dostawcy i regionu jest osobnym punktem akceptacji przed implementacją.

## 2. Przechowywanie i niezmienność

### Oryginalny PDF

- Prywatny bucket/kontener obiektowy, bez publicznego ACL i bez publicznego listowania.
- Włączone versioning oraz niezmienność wersji obiektu (Object Lock/WORM) z okresem retencji pobranym z zatwierdzonej polityki.
- Klucz obiektu jest losowym identyfikatorem, np. `tenant/<tenant_uuid>/documents/<document_uuid>/versions/<version_uuid>`; nie używa nazwy pliku, numeru faktury ani danych osobowych.
- Zapis nowej wersji tworzy nowy, niezmienny obiekt i nowy rekord metadanych. Nigdy nie nadpisuje poprzedniej wersji.
- Polityka storage zabrania zwykłym rolom aplikacyjnym nadpisania i usunięcia wersji; wyjątki retencji przechodzą przez osobny, audytowany proces.

### Metadane w bazie

Proponowany rekord `DocumentVersion`:

| Pole | Znaczenie |
|---|---|
| `tenant_id`, `document_id`, `version_id` | Stabilna tożsamość w obrębie tenant-a |
| `object_key`, `object_version_id` | Dokładny niezmienny obiekt magazynu |
| `original_sha256` | SHA-256 oryginalnych bajtów PDF przed szyfrowaniem |
| `ciphertext_sha256` | Integralność zapisanej postaci zaszyfrowanej |
| `content_length`, `media_type` | Rozmiar i wykryty typ pliku |
| `encryption_algorithm`, `nonce`, `wrapped_dek`, `kms_key_id` | Parametry szyfrowania i opakowany DEK; bez plaintext DEK |
| `uploaded_by`, `uploaded_at` | Tożsamość i czas przyjęcia |
| `retention_class`, `retain_until`, `legal_hold` | Zatwierdzona polityka retencji |
| `status`, `manifest_sha256` | Stan ingestu i digest kanonicznego manifestu |

Metadane nie zawierają treści faktury. `wrapped_dek` jest materiałem zaszyfrowanym przez KMS; nie jest kluczem jawnym.

### Ekstrakcja tekstu

Ekstrakcja jest osobnym artefaktem powiązanym z `document_id + version_id + extraction_version`:

- `extracted_text_sha256` liczone z kanonicznego tekstu ekstrakcji;
- wersja parsera/OCR i konfiguracji;
- zaszyfrowany obiekt ekstrakcji albo krótkotrwały strumień w pamięci, zgodnie z decyzją retencji;
- żadnego plaintext tekstu w bazie, task, Evidence, logach lub wynikach diagnostycznych.

Domyślnie rekomenduję zaszyfrowany obiekt ekstrakcji z retencją nie dłuższą niż oryginał. Wariant wyłącznie in-memory ogranicza trwałe kopie, ale może utrudnić reprodukcję i audyt; wymaga osobnej decyzji.

## 3. Szyfrowanie i integralność

- Każda wersja PDF otrzymuje niezależny, kryptograficznie losowy DEK.
- Szyfrowanie strumieniowe AES-256-GCM; unikalny nonce dla każdego użycia DEK.
- DEK jest opakowany przez KMS/HSM. Klucz główny nie opuszcza KMS/HSM i nie jest przechowywany w aplikacji.
- AAD wiąże co najmniej: `tenant_id`, `document_id`, `version_id`, `original_sha256`, `content_length`, `media_type` i wersję schematu.
- TLS dla transferu; brak plaintext w plikach tymczasowych, crash dump, logach, APM i śladach.
- SHA-256 oryginału jest obliczany podczas ingestu na bajtach wejściowych. Po zapisie aplikacja odczytuje dokładny `object_version_id`, weryfikuje ciphertext digest, odszyfrowuje strumień i ponownie liczy SHA-256 oryginału przed oznaczeniem wersji jako `READY`.
- Kanoniczny manifest wiąże identyfikatory dokumentu i wersji, SHA-256 PDF, ciphertext, object version, parametry szyfrowania, wersję ekstrakcji i extracted-text SHA-256. Manifest otrzymuje SHA-256 i zostaje zapisany w zaufanym Evidence; manifest nie zawiera treści.
- Rotacja KEK odbywa się przez ponowne opakowanie DEK, bez modyfikowania oryginalnych bajtów i bez zmiany `original_sha256`. Rotacja DEK wymaga odszyfrowania i ponownego zaszyfrowania jako nowej rewizji technicznej, zachowując powiązanie z oryginalną wersją.

## 4. Ingest i walidacja PDF

1. Użytkownik uwierzytelniony przez OIDC przechodzi aktualny tenant-membership i role check; MFA/step-up jest wymagane zgodnie z polityką.
2. Backend tworzy upload session i losowe `document_id` oraz `version_id`.
3. Strumień PDF trafia do kontrolowanej bramy ingestu. Nie proponuję bezpośredniego uploadu plaintext do publicznego/presigned URL.
4. Walidacja: limit rozmiaru, rzeczywisty typ pliku i sygnatura PDF, parser w izolowanym procesie, limity CPU/pamięci/stron, skan antymalware i odrzucenie pliku uszkodzonego lub zawierającego nieobsługiwane aktywne elementy. MIME dostarczony przez klienta nie jest źródłem prawdy.
5. Oryginalne bajty są hashowane, szyfrowane i zapisywane jako niezmienna wersja obiektu.
6. Aplikacja weryfikuje dokładną zapisaną wersję i oznacza dokument jako `READY` dopiero po zgodności digestów i tagu AEAD.
7. Dopiero `READY` może być użyte przez checkout i worker. Nieudany ingest nie może utworzyć zlecenia płatnego ani uruchomić Stripe.

Pliki zabezpieczone hasłem, uszkodzone, przekraczające limity lub nieobsługiwane przez parser powinny być odrzucane na pierwszym etapie; ich obsługa wymaga odrębnej decyzji.

## 5. Kontrakt zlecenia i powiązanie z invoice.verify

Zlecenie nie przenosi tekstu faktury. Przechowuje wyłącznie referencję, np.:

```json
{
  "service_id": "invoice.verify",
  "service_version": "1.0.0",
  "document_ref": {
    "document_id": "<uuid>",
    "version_id": "<uuid>",
    "original_sha256": "<64 lowercase hex>"
  }
}
```

To jest zewnętrzny kontrakt zlecenia dokumentowego, nie zmiana znaczenia wewnętrznego kontraktu ekstrakcji `invoice.verify/1.0.0`. Worker:

1. potwierdza tenant, order, requester, payment i zgodę Human Gate;
2. pobiera dokładny object version i sprawdza jego digest;
3. odszyfrowuje PDF tylko w pamięci;
4. wykonuje ekstrakcję i oblicza `extracted_text_sha256`;
5. przekazuje tekst bezpośrednio do istniejącego runtime fakturowego, bez zapisywania go w `task` lub Evidence;
6. wiąże wynik z `document_id`, `version_id`, `original_sha256`, `extracted_text_sha256`, `run_id`, modelem i `business_result_sha256`.

Do czasu ukończenia ingestu i akceptacji tego kontraktu checkout dla `invoice.verify` musi pozostać fail-closed. Nie wolno używać pola `task` jako tymczasowego magazynu.

## 6. Endpointy i kontrola dostępu

Proponowane endpointy — do implementacji dopiero po akceptacji:

| Endpoint | Dostęp i działanie |
|---|---|
| `POST /api/v1/documents` | OIDC + aktywne membership; przyjęcie strumienia PDF i utworzenie wersji |
| `GET /api/v1/documents/{document_id}` | Tenant-scoped metadane bez treści |
| `GET /api/v1/documents/{document_id}/versions/{version_id}` | Metadane dokładnej wersji, hash i stan retencji |
| `GET /api/v1/documents/{document_id}/versions/{version_id}/content` | Autoryzowany strumień oryginału; brak publicznego URL, krótki czas i audyt |
| wewnętrzny `GET`/service method | Tylko worker service identity; pobranie konkretnej wersji do przetwarzania |

Role rozdzielone: `invoice_uploader`, `invoice_reader`, worker service identity i osobna rola administracji retencją/KMS. Sam tenant API key nie wystarcza do pobrania PDF. Każde żądanie sprawdza aktualne membership, status użytkownika, tenant i relację użytkownik–zlecenie. Dostęp do treści jest logowany metadanymi, bez treści lub sekretów.

## 7. Evidence — wyłącznie referencje i dowody

Zaufane rekordy Evidence mogą zawierać:

- `document_id`, `version_id`, `tenant_id`, uploader i timestamp;
- `original_sha256`, `ciphertext_sha256`, `object_version_id`, `manifest_sha256`;
- `extraction_version`, `extracted_text_sha256`;
- order/job/run IDs i `business_result_sha256`;
- wynik weryfikacji integralności, źródłowy commit oraz producer metadata.

Zakazane w Evidence, `task`, `StripeEvent`, logach i telemetryce: PDF, base64 PDF, oryginalny/wyekstrahowany tekst, prompt, klucze, tokeny, presigned URL i pełne payloady dokumentu.

## 8. Retencja, usuwanie i legal hold

Nie wpisuję arbitralnie 7 lub 10 lat. Okres ma wynikać z zatwierdzonej polityki prawno-księgowej dla jurysdykcji właściciela faktury, rodzaju dokumentu i umowy z klientem.

Wymagane zachowania:

- `retain_until` przypisany przy przyjęciu na podstawie wersjonowanej klasy retencji;
- legal hold blokuje usunięcie niezależnie od upływu daty;
- usuwanie jest możliwe dopiero po retencji, braku legal hold i autoryzacji oddzielnej roli;
- usunięcie obejmuje wszystkie wersje obiektu, szyfrowane ekstrakcje i kopie zgodnie z polityką backupów;
- crypto-erasure polega na zniszczeniu odpowiedniego opakowanego DEK po spełnieniu wymogów retencji;
- w Evidence pozostaje tombstone i dowód usunięcia bez treści dokumentu;
- odtworzenie backupu nie może przywrócić dostępu po crypto-erasure ani ominąć legal hold.

## 9. Testy odbiorcze przed uruchomieniem

1. Dwie wersje tego samego dokumentu mają odrębne `version_id` i object version; poprzednia wersja pozostaje niezmienna.
2. Zmiana jednego bajtu PDF, ciphertext, nonce/tag, AAD, object version lub metadanych powoduje fail-closed przed akceptacją wyniku.
3. Podmiana `tenant_id`, `document_id` lub `version_id` nie pozwala odszyfrować ani pobrać cudzego dokumentu.
4. Rola użytkownika bez `invoice_reader` i obcy tenant nie pobierają treści.
5. Dowód źródła i wynik wiążą dokładny `original_sha256`, `extracted_text_sha256`, `run_id` i `business_result_sha256`.
6. Testy sprawdzają, że PDF, tekst, prompt, plaintext DEK i presigned URL nie pojawiają się w task, Evidence JSON, StripeEvent, logach ani raportach diagnostycznych.
7. Testy retencji: brak usuwania przed terminem, legal hold blokuje usunięcie, po terminie wykonywany jest zatwierdzony proces i pozostaje tombstone.
8. Test awarii KMS, timeout storage, niezgodnego digestu i przerwanego uploadu nie pozostawia dokumentu w stanie `READY` ani nie inicjuje płatności.

## 10. Wymagane decyzje właściciela przed implementacją

- Dostawca storage i region/data residency.
- Dostawca KMS/HSM, sposób provisioningu, rotacji i awaryjnej niedostępności.
- Tryb Object Lock/WORM i zatwierdzona klasa oraz okres retencji.
- Czy ekstrakcja tekstu ma być trwałym zaszyfrowanym artefaktem, czy tylko krótkotrwałym materiałem in-memory.
- Role uprawnione do uploadu, odczytu oryginału, pobrania przez worker i administracji retencją.
- Limity PDF, obsługa plików chronionych hasłem oraz wymagany skaner/parser.

**Brak akceptacji oznacza: brak implementacji i brak aktywacji płatnego checkout dla faktur.**
