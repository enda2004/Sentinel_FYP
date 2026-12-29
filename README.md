# Sentinel — passive Wi-Fi & Bluetooth LE intruder alarm

A residential presence monitor, in development. The aim is to tell who is
home by listening to the signals phones, watches and laptops broadcast:
known household members will be enrolled as a set of devices, and anything
unrecognised that lingers nearby will raise an alarm. It is to be entirely
passive: it never transmits, associates or probes.

## Status

There is no program to run yet. So far this is a set of Rust libraries with
their tests, and two helper scripts:

- `sentinel-core`: addresses, device fingerprints, vendor lookup,
  configuration, and the format capture will use to send to the engine.
- `sentinel-capture`: passive Wi-Fi and Bluetooth LE capture, replay of
  capture files, a synthetic household for testing without radios, and the
  sender that will feed the engine.
- `sentinel-store`: PostgreSQL storage for devices, people, presence and
  alerts, with retention limits and erasure.
- `scripts/monitor-mode.sh` puts a Wi-Fi adapter into monitor mode, and
  `tools/build-oui-table.py` builds the vendor table.

Still to come: the engine that will receive what capture hears, decide who is
home and raise alerts; the programs that will run all of this; and a dashboard.
Until then nothing fills the database or applies the retention limits.

## Tests

Building needs the libpcap development files: `libpcap-dev` on Debian and
Raspberry Pi OS.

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
