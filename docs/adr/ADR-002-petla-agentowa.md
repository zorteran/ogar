# ADR-002: Pętla agentowa

Status: przyjęty (implementacja w Etapie 1) · Data: 2026-11-25

## Kontekst
Modele docelowe to lokalne ~27–35B za LiteLLM/vLLM (OpenAI-compatible). Potrzebujemy ścisłej
kontroli nad kontekstem (domyślnie 32k), małych zestawów narzędzi, walidacji i ponawiania
błędnych tool calls, obsługi `reasoning_content` oraz deterministycznych testów na nagranych
odpowiedziach. Rozważane: Pydantic AI albo własna cienka pętla.

## Decyzja
Własna cienka pętla nad `/v1/chat/completions` (`httpx`):
- narzędzia opisane modelami Pydantic → JSON Schema generowana w kodzie; argumenty walidowane
  przed wykonaniem, przy błędzie do modelu wraca krótki komunikat i następuje retry (limit);
- budżet tokenów per wywołanie i per misja liczony przez program; historia przycinana
  deterministycznie (wyniki narzędzi to i tak tylko streszczenia + referencje);
- aliasy modeli per rola (`ogar-planner`, `ogar-worker`, `ogar-reporter`, `ogar-extractor`);
- `reasoning_content` zapisywany do trace'a, nigdy odsyłany do modelu;
- mock LLM odtwarzający nagrane odpowiedzi dla testów agentów;
- dyrektywa języka outputu doklejana do promptu systemowego przez kod.

## Dlaczego nie Pydantic AI
Dobra biblioteka, ale abstrakcja nad historią wiadomości i retry utrudnia to, na czym nam
najbardziej zależy: dokładne sterowanie tym, co trafia do kontekstu małego modelu, oraz
nagrywanie/odtwarzanie na poziomie surowego żądania. Dochodzi kolejna zależność do utrzymania
w sieci izolowanej. Decyzję można odwrócić: narzędzia są zwykłymi funkcjami z modelami Pydantic.

## Konsekwencje
Sami utrzymujemy ~kilkaset linii pętli i test na mock LLM dla każdego agenta.
