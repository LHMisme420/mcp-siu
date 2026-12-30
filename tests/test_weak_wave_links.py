"""Weak cross-wave linkage (weak_wave_links): a separate, weaker tier below campaigns.
Fixtures in fixtures/traffic/weak_links/ are synthetic, except
mt_wild_inference_wave2_ua_changed, which rewrites wave 2's user-agent in the public
wild AI-inference waves.

Contract change (traffic-0.9.0): a weak link needs shared rare requests, meaning paths
that are not commonly probed. The four fixtures originally named mt_* share only
commonly probed AI-inference paths, the same evidence that links unrelated scanners
using the same wordlist, so they are now must-not-link. Fixtures whose waves also share
unusual paths (tuned/mt_rare_*) are the must-link cases."""
import glob, os
from mcp_siu.traffic import analyze

D = os.path.join(os.path.dirname(__file__), "..", "fixtures", "traffic")
W = os.path.join(D, "weak_links")
T = os.path.join(W, "tuned")
HO = os.path.join(W, "heldout")

def load(name, base=W):
    return open(os.path.join(base, name), "rb").read()

# Reclassified: these share only commonly probed paths.
RECLASSIFIED_COMMON_ONLY = [
    "mt_same_requests_ua_changed.jsonl",
    "mt_same_ua_requests_changed.jsonl",
    "mt_both_changed_strong_overlap.jsonl",
    "mt_wild_inference_wave2_ua_changed.jsonl",
]
MUST_NOT_LINK = [
    "mn_exact_repeat_is_campaign.jsonl",
    "mn_same_ua_thin_overlap.jsonl",
    "mn_both_changed_moderate_overlap.jsonl",
    "mn_same_requests_too_few_distinctive.jsonl",
    "mn_within_wave_gap.jsonl",
    "mn_benign_repeat_ua_changed.jsonl",
    "mn_benign_repeat_requests_changed.jsonl",
    "mn_missing_ua_requests_changed.jsonl",
    "mn_no_timestamps.jsonl",
    "mn_second_wave_clean.jsonl",
] + RECLASSIFIED_COMMON_ONLY

TUNED_MUST_LINK = {
    "mt_rare_shared_ua_changed.jsonl": "user_agent_changed_same_requests",
    "mt_rare_shared_same_custom_ua_requests_changed.jsonl": "same_user_agent_requests_changed",
    "mt_rare_shared_both_changed.jsonl": "user_agent_and_requests_changed",
}
TUNED_MUST_NOT_LINK = [
    "mn_unrelated_secrets_list_diff_ua.jsonl",
    "mn_unrelated_inference_list_diff_ua.jsonl",
    "mn_unrelated_same_library_ua_secrets_overlap.jsonl",
    "mn_unrelated_harvest_then_secrets_diff_ua.jsonl",
    "mn_unrelated_harvest_list_diff_ua.jsonl",
    "mn_unrelated_mgmt_sweep_same_curl_ua.jsonl",
    "mn_unrelated_inference_list_same_library_ua_changed_set.jsonl",
    "mn_unrelated_common_lists_different_rare_paths.jsonl",
    "mn_unrelated_one_shared_rare_path.jsonl",
]
HELDOUT_MUST_LINK = ["h_mt_rare_shared_ua_changed.jsonl", "h_mt_rare_shared_both_changed.jsonl"]
HELDOUT_MUST_NOT_LINK = [
    "h_mn_unrelated_secrets_list_same_library_ua.jsonl",
    "h_mn_unrelated_inference_subset_diff_ua.jsonl",
    "h_mn_unrelated_one_shared_rare_path.jsonl",
    "h_mn_original_style_common_inference_ua_changed.jsonl",
    "h_mn_benign_repeat_rare_paths_clean.jsonl",
]

def names(d):
    return sorted(os.path.basename(p) for p in glob.glob(os.path.join(d, "*.jsonl")))

def test_fixture_sets_are_complete():
    assert names(W) == sorted(MUST_NOT_LINK)
    assert names(T) == sorted(list(TUNED_MUST_LINK) + TUNED_MUST_NOT_LINK)
    assert names(HO) == sorted(HELDOUT_MUST_LINK + HELDOUT_MUST_NOT_LINK)

def test_original_common_only_must_link_fixtures_are_not_linked():
    for name in RECLASSIFIED_COMMON_ONLY:
        assert analyze(load(name))["weak_wave_links"] == [], name

def test_must_not_link_fixtures_get_no_weak_link():
    for name in MUST_NOT_LINK:
        assert analyze(load(name))["weak_wave_links"] == [], name

def test_tuned_rare_shared_fixtures_get_one_weak_link_of_the_expected_kind():
    for name, kind in TUNED_MUST_LINK.items():
        links = analyze(load(name, T))["weak_wave_links"]
        assert len(links) == 1, (name, links)
        assert links[0]["kind"] == kind and links[0]["tier"] == "weak", (name, links[0])
        assert len(links[0]["waves"]) == 2

def test_tuned_unrelated_scanner_fixtures_get_no_weak_link():
    for name in TUNED_MUST_NOT_LINK:
        assert analyze(load(name, T))["weak_wave_links"] == [], name

def test_heldout_fixtures_match_their_expected_links():
    for name in HELDOUT_MUST_LINK:
        assert len(analyze(load(name, HO))["weak_wave_links"]) == 1, name
    for name in HELDOUT_MUST_NOT_LINK:
        assert analyze(load(name, HO))["weak_wave_links"] == [], name

def test_exact_repeat_stays_an_exact_campaign_only():
    r = analyze(load("mn_exact_repeat_is_campaign.jsonl"))
    assert len(r["campaigns"]) == 1 and r["weak_wave_links"] == []

def test_weak_link_states_rare_evidence_and_claims_no_actor_or_ai():
    l = analyze(load("mt_rare_shared_same_custom_ua_requests_changed.jsonl", T))["weak_wave_links"][0]
    e = l["evidence"]
    assert e["shared_rare_requests"] == 2 and e["union_rare_requests"] == 4
    assert e["jaccard_rare"] == 0.5
    assert e["shared_requests"] == ["GET /internal/ledger-export", "GET /ops/legacy-console"]
    assert e["user_agent_changed"] is False and e["request_set_changed"] is True
    assert e["user_agents"] == [["probe-tool/1.0"], ["probe-tool/1.0"]]
    assert e["generic_user_agent"] == [False, False]
    assert "does not establish the same actor" in l["disclaimer"]
    assert "does not attribute the activity to an AI agent" in l["disclaimer"]

def test_generic_library_user_agent_is_reported():
    l = analyze(load("h_mt_rare_shared_ua_changed.jsonl", HO))["weak_wave_links"][0]
    assert l["evidence"]["generic_user_agent"] == [False, False]
    r = analyze(load("mn_unrelated_same_library_ua_secrets_overlap.jsonl", T))
    assert r["weak_wave_links"] == []

def test_ruleset_version_marks_the_new_output():
    assert analyze(load("mt_rare_shared_ua_changed.jsonl", T))["ruleset_version"] == "traffic-0.9.0"

# Verdicts, actor counts and campaign counts recorded on the merged 0.28.1 base (30708e4),
# before weak_wave_links existed.
BASE_RESULTS = {
    "mn_benign_repeat_requests_changed.jsonl": ("CLEAN", 0, 0),
    "mn_benign_repeat_ua_changed.jsonl": ("CLEAN", 0, 0),
    "mn_both_changed_moderate_overlap.jsonl": ("PROBED", 0, 0),
    "mn_exact_repeat_is_campaign.jsonl": ("PROBED", 0, 1),
    "mn_missing_ua_requests_changed.jsonl": ("PROBED", 0, 0),
    "mn_no_timestamps.jsonl": ("PROBED", 0, 0),
    "mn_same_requests_too_few_distinctive.jsonl": ("PROBED", 0, 0),
    "mn_same_ua_thin_overlap.jsonl": ("PROBED", 0, 0),
    "mn_second_wave_clean.jsonl": ("PROBED", 0, 0),
    "mn_within_wave_gap.jsonl": ("PROBED", 0, 0),
    "mt_both_changed_strong_overlap.jsonl": ("PROBED", 0, 0),
    "mt_same_requests_ua_changed.jsonl": ("PROBED", 0, 0),
    "mt_same_ua_requests_changed.jsonl": ("PROBED", 0, 0),
    "mt_wild_inference_wave2_ua_changed.jsonl": ("PROBED", 2, 0),
}

def test_weak_links_do_not_change_verdicts_actors_or_campaigns():
    assert sorted(BASE_RESULTS) == sorted(MUST_NOT_LINK)
    for name, (verdict, actors, campaigns) in BASE_RESULTS.items():
        r = analyze(load(name))
        assert (r["verdict"], len(r["actors"]), len(r["campaigns"])) == (verdict, actors, campaigns), name

def test_existing_public_fixtures_gain_no_weak_links():
    for p in sorted(glob.glob(os.path.join(D, "*.jsonl"))):
        r = analyze(open(p, "rb").read())
        if "weak_wave_links" in r:
            assert r["weak_wave_links"] == [], p

def test_weak_links_are_deterministic():
    raw = load("mt_rare_shared_ua_changed.jsonl", T)
    assert analyze(raw) == analyze(raw)
