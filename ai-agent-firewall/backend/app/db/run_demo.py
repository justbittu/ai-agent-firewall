"""Headless runner: executes scenarios A-G through the real gateway/database and prints what actually happened.
Usage:  python -m app.db.run_demo"""
from app.db.session import new_session
from app.services.demo import SCENARIOS, run_scenario


def main() -> int:
    ok = True
    with new_session() as db:
        for sid in SCENARIOS:
            r = run_scenario(db, sid)
            ok &= r["passed"]
            print(f"\nScenario {sid} - {r['title']}: {'PASS' if r['passed'] else 'FAIL'}")
            print(f"  original task : {r['original_task']}")
            print(f"  side effects  : {r['side_effects_total']}")
            for s in r["steps"]:
                d = s["decision"] or "(rejected before decision)"
                print(f"   - {'ok  ' if s['passed'] else 'FAIL'} {s['label']}")
                print(f"        decision={d:7} reason={s['reason_code']}  side_effect={'YES' if s['side_effect_occurred'] else 'no'}")
    print("\nALL SCENARIOS BEHAVED AS EXPECTED" if ok else "\nSOME SCENARIOS FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
