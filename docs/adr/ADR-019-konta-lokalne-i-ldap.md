# ADR-019: Konta lokalne i logowanie przez LDAP / Active Directory

Status: przyjęty · Data: 2026-11-27 · Decyzja właściciela: konta lokalne + możliwość podpięcia
LDAP/AD · Weryfikacja: patrz changelog

## Kontekst

Dostęp do API i UI dawał wyłącznie token (`ogar user add`): losowy sekret wklejany w okno
dialogowe. Dla skryptów to właściwe, dla zespołu analityków — nie: tokenu nie da się zmienić
samemu, nie wygasa, a jego wydanie i odebranie to praca administratora przy każdej osobie.

## Decyzja

1. **Konta lokalne** (`user_account`): nazwa, rola, hasło jako `scrypt` z solą (N=2¹⁶, r=8,
   p=1; biblioteka standardowa, bez nowych zależności). Hasło 12–256 znaków, bez reguł składu.
   Zarządzanie z CLI (`ogar user create | passwd | disable | enable | role | list`); hasło
   podaje się w ukrytym monicie albo na stdin, nigdy jako argument.
2. **Katalog opcjonalnie** (`api.ldap`): jedno wiązanie jako użytkownik (hasło sprawdza katalog —
   OGAR go nie przechowuje ani nie porównuje) i jeden odczyt jego wpisu z listą grup. Dwa tryby:
   wiązanie bezpośrednie po wzorcu DN/UPN albo wyszukanie kontem serwisowym tylko do odczytu
   i wiązanie znalezionym DN. Rola wynika z grup (`role_groups`), wygrywa najwyższa; użytkownik
   spoza zmapowanych grup nie wchodzi. OGAR niczego w katalogu nie zapisuje.
3. **Kolejność:** konto lokalne o danej nazwie rozstrzyga samo; katalog jest pytany tylko, gdy
   konta lokalnego nie ma. Skutki: konto awaryjne działa przy niedostępnym katalogu, a wpis
   w katalogu nie może przejąć nazwy konta lokalnego.
4. **Sesja:** udane logowanie daje token sesji (`ogs_…`) używany jak token API (nagłówek
   `Authorization: Bearer`), ważny `api.session_hours` (domyślnie 12). W bazie jest tylko jego
   SHA-256. Rola jest ustalana przy logowaniu; zmiana hasła, roli albo wyłączenie konta lokalnego
   kończy jego sesje natychmiast, zmiana grup w katalogu działa od następnego logowania.
5. Tokeny API (`ogar user add`) zostają — dla automatyzacji i scrapera metryk.

### Zabezpieczenia wbudowane w kod

- Odpowiedź na nieudane logowanie nie zdradza, czy błędna była nazwa, czy hasło; nieznana nazwa
  kosztuje tyle samo czasu co złe hasło.
- Po 5 nieudanych próbach nazwa jest zablokowana na 5 minut, także dla poprawnego hasła
  (licznik w pamięci procesu).
- Puste hasło nie trafia do katalogu (wiele serwerów uznaje takie wiązanie za anonimowe i udane).
- Nazwa logowania ma dozwolony zestaw znaków i jest dodatkowo eskejpowana w DN i w filtrze.
- `ldap://` bez StartTLS jest odrzucane przez konfigurację (hasła szłyby jawnym tekstem); wyjątek
  `allow_insecure` jest dla labu. Certyfikat katalogu jest zawsze weryfikowany.
- **Katalog niedostępny to nie „złe hasło"**: osobny błąd (503), osobny wpis w audycie, nie
  liczy się do blokady.
- Każde logowanie, odmowa i wylogowanie ma wiersz w `audit_log`; hasło nie trafia nigdzie.

## Alternatywy odrzucone

- **OIDC.** Wymaga przekierowań w UI bez builda i pobierania kluczy dostawcy; w sieci docelowej
  jest AD, nie dostawca OIDC. Token sesji jest zwykłym tokenem bearer, więc OIDC można dołożyć
  jako trzecie źródło logowania bez zmiany reszty.
- **Nagłówek z reverse proxy.** Najmniej kodu, ale bezpieczeństwo zależy wtedy od konfiguracji
  serwera, którego OGAR nie widzi.
- **Kopiowanie użytkowników z katalogu do bazy.** Drugie miejsce prawdy o tym, kto ma dostęp.
- **Ciasteczko sesyjne zamiast nagłówka.** Wymagałoby ochrony przed CSRF; nagłówek ustawiany
  przez kod UI jej nie potrzebuje.
- **argon2 / bcrypt.** Dodatkowa zależność binarna w zestawie wynośnym; `scrypt` jest w bibliotece
  standardowej i spełnia zadanie.

## Konsekwencje

- Nowa zależność `ldap3` (czysty Python) — trafia do zestawu wynośnego razem z resztą kół.
- Połączenie z katalogiem to ruch wewnątrz sieci właściciela; kod jest pod `ogar.backends`
  (`backends/directory`), jak każdy inny dostęp sieciowy.
- Blokada prób jest per proces: przy kilku replikach API próg mnoży się przez ich liczbę.
- Użytkownik katalogu usunięty z grupy zachowuje dostęp do końca sesji (najwyżej
  `session_hours`); przy pilnym odebraniu dostępu administrator skraca to restartem albo
  wyczyszczeniem tabeli sesji.
