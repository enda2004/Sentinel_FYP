# Sentinel — passive Wi-Fi & Bluetooth LE intruder alarm

A residential presence monitor, in development. The aim is to tell who is
home by listening to the signals phones, watches and laptops broadcast:
known household members will be enrolled as a set of devices, and anything
unrecognised that lingers nearby will raise an alarm. It is to be entirely
passive: it never transmits, associates or probes.

## Tests

The storage tests need a PostgreSQL database. Docker Compose can start a
throwaway one, on 127.0.0.1:55432 with its data in memory:

```bash
docker compose --profile test up -d --wait test-db
cargo test --workspace
docker compose --profile test down
```

Nearly every test gets a schema of its own in that database and drops it
afterwards; one connection test uses the main schema.
`SENTINEL_TEST_DATABASE_URL` points the tests at a different database: never
one that holds real data.
