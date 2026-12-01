# Zasada testowania aplikacji Android na fizycznym telefonie

Gdy zmiany w aplikacji Android (`nOpenWrtRemote.App`) wymagają przetestowania na fizycznym telefonie przez ADB:

1. Zawsze sprawdź najpierw `adb devices` (bez flagi `-s`).
2. Jeśli żaden telefon nie jest podłączony przez USB, **poinformuj użytkownika po polsku o konieczności podłączenia telefonu do testów aplikacji i poczekaj na jego potwierdzenie**, zanim podejmiesz próbę instalacji lub testów na urządzeniu.
3. Nigdy nie pomijaj ani nie symuluj testów na fizycznym telefonie, gdy telefon nie jest jeszcze podpięty — dokończ kroki po stronie kodu/builda i poproś użytkownika o podłączenie telefonu.
