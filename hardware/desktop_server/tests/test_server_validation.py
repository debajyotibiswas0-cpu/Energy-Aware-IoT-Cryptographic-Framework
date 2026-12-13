import unittest

from server import (
    parse_report,
    IV_G_CHALLENGE_SIZE,
    IV_G_MAX_ENERGY_AGE_US,
    IV_G_TRAFFIC_WINDOW_US,
)


class TestTelemetryValidation(unittest.TestCase):

    def test_valid_reports(self):
        cases = [
            (0.85, 1.0, "SYNCED"),
            (0.0, 0.0, "UNSYNC"),
            (0.30, 2.5, "DEGRADED"),
        ]

        for energy, traffic, sync in cases:
            for report_type in ("APPLICATION", "CONTROL"):
                with self.subTest(
                    energy=energy, traffic=traffic,
                    sync=sync, report_type=report_type
                ):
                    body = (
                        f"type={report_type};"
                        f"energy={energy};traffic={traffic};"
                        f"sync={sync};"
                        "energy_age_us=1000;"
                        "traffic_age_us=2000"
                    )

                    challenge = None

                    if report_type == "CONTROL":
                        challenge = bytes(
                            [0xAB] * IV_G_CHALLENGE_SIZE
                        )
                        body += ";challenge=" + challenge.hex()

                    self.assertEqual(
                        parse_report(body),
                        {
                            "type": report_type,
                            "energy": energy,
                            "traffic": traffic,
                            "sync": sync,
                            "energy_age_us": 1000,
                            "traffic_age_us": 2000,
                            "challenge": challenge,
                        },
                    )

    def test_invalid_reports(self):
        cases = [
            "energy=0.8;energy=0.9;traffic=1;sync=SYNCED",
            "energy=0.8;traffic=1",
            "energy=0.8;traffic=1;sync=SYNCED;extra=1",
            "energy=nan;traffic=1;sync=SYNCED",
            "energy=inf;traffic=1;sync=SYNCED",
            "energy=0.8;traffic=inf;sync=SYNCED",
            "energy=1.1;traffic=1;sync=SYNCED",
            "energy=0.8;traffic=-1;sync=SYNCED",
            "energy=abc;traffic=1;sync=SYNCED",
            "energy=0.8;traffic=1;sync=UNKNOWN",
            "energy=0.8;traffic=1;sync=SYNCED;broken",
        ]

        for fields in cases:
            body = (
                "type=APPLICATION;" + fields
                + ";energy_age_us=1000;traffic_age_us=2000"
            )

            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    parse_report(body)

        with self.assertRaises(ValueError):
            parse_report("")

    def test_invalid_measurement_ages(self):
        for field, maximum in (
            ("energy_age_us", IV_G_MAX_ENERGY_AGE_US),
            ("traffic_age_us", IV_G_TRAFFIC_WINDOW_US - 1),
        ):
            for invalid in (
                "-1", "01", "1.5", "nan",
                str(maximum + 1)
            ):
                values = {
                    "type": "APPLICATION",
                    "energy": "0.85",
                    "traffic": "1.0",
                    "sync": "SYNCED",
                    "energy_age_us": "0",
                    "traffic_age_us": "0",
                }

                values[field] = invalid

                body = ";".join(
                    f"{key}={value}"
                    for key, value in values.items()
                )

                with self.subTest(field=field, value=invalid):
                    with self.assertRaises(ValueError):
                        parse_report(body)

    def test_control_challenge_requirements(self):
        body = (
            "type=CONTROL;energy=0.85;traffic=1;"
            "sync=SYNCED;energy_age_us=0;traffic_age_us=0"
        )

        for invalid in (
            "",
            ";challenge=00",
            ";challenge=" + "GG" * IV_G_CHALLENGE_SIZE,
            ";challenge=" + "AB" * IV_G_CHALLENGE_SIZE,
        ):
            with self.subTest(challenge=invalid):
                with self.assertRaises(ValueError):
                    parse_report(body + invalid)

        application = body.replace(
            "type=CONTROL", "type=APPLICATION"
        )

        with self.assertRaises(ValueError):
            parse_report(
                application
                + ";challenge="
                + "ab" * IV_G_CHALLENGE_SIZE
            )


if __name__ == "__main__":
    unittest.main()
