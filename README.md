# OPA Worker Demo

Локальний приклад Policy as Code на TypeScript, Cloudflare Workers і Open Policy Agent. Worker передає JSON у скомпільовану політику WebAssembly та повертає рішення. Для запуску не потрібні ключі AI, обліковий запис Cloudflare чи хмарний деплой.

## Швидкий старт

Node.js 24 LTS і npm. У першому терміналі виконайте

```sh
git clone https://github.com/Realhandreader/opa-worker-demo.git
cd opa-worker-demo
npm ci
npm run dev
```

Коли сервер запуститься, відкрийте другий термінал у каталозі репозиторію.

```sh
npm run demo
```

Enter надсилає запит або переходить до наступної сцени. Для всіх семи запитів без пауз виконайте `npm run demo -- --auto`. [Сценарій і джерела](demo/README.md) · [Запис відповідей](demo/replay.txt)

## Один запит вручну

```sh
curl -i -H 'Content-Type: application/json' \
  -d '{"classification":"confidential"}' http://127.0.0.1:8787/
```

Очікуйте HTTP 200 і `{"allow":false}`. Замініть confidential на public для дозволу. Пошкоджений JSON повертає 400, методи крім POST — 405, помилка рушія — 500.

**Межі прикладу.** [Правило](policies/policy.rego) перевіряє лише точний рядок public у полі classification. Мітку задає клієнт. [Worker](src/index.ts) не аналізує текст, не викликає модель і не контролює подальшу передачу документа. Використовуйте синтетичні дані. Для реального застосування потрібні довірені мітки й шлюз, який зупинить передачу за відмови або помилки.

## Перевірка й оновлення

- `npm test` запускає [інтеграційні тести](tests/integration/policy.test.ts) на зібраному Wasm.
- `npm run check` перевіряє типи Worker. Після змін конфігурації оновіть декларації через `npm run types`.
- Готовий [модуль](build/policy.wasm) уже в репозиторії. Для зміни правила потрібен [OPA CLI](https://www.openpolicyagent.org/docs/wasm) версії 1.x. З кореня виконайте

```sh
opa test policies -v
opa eval -d policies/policy.rego -i input.json 'data.security.allow'
opa build -t wasm -e security/allow -o bundle.tar.gz policies/policy.rego
tar -xzf bundle.tar.gz -C build
npm test
```

Перезапустіть локальний сервер після зміни Wasm. Вихідний файл правила розташований у policies, каталог build містить результат компіляції.
