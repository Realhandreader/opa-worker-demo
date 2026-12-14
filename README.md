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

## Повний показ

Після запуску `npm run dev` використайте другий термінал.

| Команда | Результат |
|---|---|
| `npm run demo:compare` | 11 пар рішень Rego v1 і ABAC v2 |
| `npm run demo:jws` | 7 сцен Ed25519 із трасуванням і тестовим перекладом |
| `npm run demo:output` | 7 автономних перевірок відповіді без мережі |

Для інтерактивного показу — `node demo/live-jws.mjs --mock`. Реєстр, документи, MFA й відповіді моделі синтетичні. Підписи та рішення Wasm обчислюються під час запуску.

[План презентації](demo/presentation-plan.md) · [Інструкція Pop!_OS](demo/pop-os.md) · [Власний Cloudflare](demo/setup.md)

## Перевірка

`npm test` запускає Vitest, `npm run check` перевіряє типи. З OPA CLI 1.x виконайте `npm run test:policy`, `npm run build:policy` та `npm run build:demo`.

POST /v1/decide приймає {"labels":["public","local_only"]} і повертає маршрут local. У /v1/demo-infer за замовчуванням немає доступу до AI. Для автономного показу цей маршрут не потрібний.
