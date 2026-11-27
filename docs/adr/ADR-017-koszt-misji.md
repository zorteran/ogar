# ADR-017: Koszt misji — co mierzymy i limity długości tekstów agentów

Status: przyjęty · Data: 2026-11-27 · Weryfikacja: patrz changelog

## Kontekst

Misja raportowała koszt jako sumę tokenów promptu i odpowiedzi ze wszystkich tur: 200–500 tys.
Pomiar na 30 godzinach misji labowych (Qwen 3.5 27B, serwer z cache prefiksu) pokazał, że ta
liczba nie opisuje kosztu:

- **Czas misji to generowanie tekstu.** Narzędzia (zapytania do SIEM) zajmują 1–6 s na misję,
  model 3–10 minut. Prompt jest w ok. 88% trafieniem w cache (164 z 186 tys. tokenów na misję)
  i kosztuje ułamek sekundy na turę; odpowiedź powstaje z prędkością 30–45 tokenów/s.
- **Ok. 60% wygenerowanych tokenów to opisy przy zapisie**: obserwacje, ustalenia, luki,
  podsumowanie workera, uzasadnienie werdyktu, opis intencji, podsumowanie misji. Mediany były
  2–4 razy dłuższe, niż prosił prompt („2–4 zdania" → 985 znaków), a każdy poziom powtarzał
  poprzedni (obserwacja → ustalenie → podsumowanie → uzasadnienie werdyktu).

## Decyzja

1. **Liczymy trafienia w cache.** `agent_step.cached_tokens` (z `usage.prompt_tokens_details`
   serwera; 0, gdy serwer ich nie podaje). CLI, raport, API, UI i eval pokazują je obok
   dotychczasowych liczb; eval ma kolumnę `new` = prompt − cache + odpowiedź. Dotychczasowe pole
   `tokens` i porównanie z baseline nie zmieniają znaczenia.
2. **Limity długości w schematach narzędzi**, nie tylko w promptach. Opis pola podaje cel
   (np. „ok. 350 znaków"), schemat — luźniejszy twardy limit (`maxLength`). Przekroczenie to
   błąd walidacji, który model poprawia w kolejnej turze; nic nie jest po cichu obcinane.

   | Pole | cel | limit |
   |---|---|---|
   | obserwacja | 350 | 600 |
   | ustalenie (opis) | 900 | 1500 |
   | luka, trop | 1–2 zdania | 450 |
   | podsumowanie workera | 300 | 600 |
   | opis intencji | 450 | 800 |
   | uzasadnienie werdyktu | 400 | 700 |
   | podsumowanie misji | 500 | 1000 |

3. Prompt workera prosi o jeden fakt na obserwację i pozwala wołać kilka narzędzi w jednej turze.

## Alternatywy odrzucone

- **Ciche obcinanie za długich tekstów.** Obcięta obserwacja to uszkodzony dowód.
- **Skracanie kontekstu promptu.** Mierzalnie zmniejsza liczbę „tokenów", prawie nie zmienia czasu.
- **Jedno narzędzie zapisujące wszystko naraz.** Oszczędza tury, nie tekst; a ustalenie musi
  cytować identyfikatory obserwacji, które powstają dopiero przy zapisie.
- **Mniejszy budżet kroków workera.** Tnie jakość (mniej zapytań), nie gadatliwość.

## Konsekwencje

- Raport końcowy pisze reporter z ustaleń i obserwacji — krótsze obserwacje to mniej materiału;
  ustalenia zachowały najluźniejszy limit właśnie dlatego.
- Modele piszą „do limitu": mediany po zmianie leżą między celem a limitem. Kilka procent
  wywołań przekracza limit i kosztuje dodatkową turę.
- Najdroższą pozostałą pozycją jest ręcznie pisany ES|QL (ok. 20% czasu modelu, ponad 4 zapytania
  na workera). Tego ten ADR nie rusza.
