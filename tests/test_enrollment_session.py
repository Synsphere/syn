"""One native-decision fixture, real HD and Agent encryption/verification.

All roots, host approvals and credential stores are explicit test fixtures.
Passing these tests is not a production unlock or a human consent receipt.
"""
from __future__ import annotations
import copy
import hashlib
import time
import pytest

from syn.agent import adoption
from tests.test_host_selected_key import sealed_request as sealed_request
from tests.test_windows_host_custody import core

GROUP = "be31002b-b7a6-4e46-bd29-4e39fb04e31e"


def scope(call, *, selected=True):
    grant=call["grant"]["grant"]
    return {"profile":"syn.enrollment-session-scope/1", "network_id":"fixture", "group_id":GROUP,
        "group_epoch":1,"duration_seconds":900,"targets":[{"temporary_public_key":grant["temporary_public_key"],
        "offer_sha256":grant["offer_sha256"],"selected_public_key_hash":grant["selected_public_key_hash"] if selected else None}]}


def begin(case, *, selected=True):
    broker, _, call, _, _=case; prompts=[]
    def native_decision(message):
        prompts.append(message)
        assert len(prompts)==1, "An admitted step must not open another native approval"
        return True
    broker.approve=native_decision
    base={key:call[key] for key in ("service","account","pin")}
    result=broker.request({**base,"op":"enrollment_begin","scope":scope(call,selected=selected)})
    assert len(prompts)==1
    return broker,base,result,prompts


def test_one_unlock_covers_real_selected_key_and_current_group_only(sealed_request):
    broker,base,unlocked,prompts=begin(sealed_request)
    _,vault,call,receiver,_=sealed_request; token=unlocked["token"]
    envelope=broker.request({**call,"enrollment_token":token})
    grant,gh=adoption._verify_grant(call["grant"],bytes.fromhex(call["pin"]),int(time.time()))
    request,rh=adoption._verify_request(call["request"],grant,gh,int(time.time()))
    selected=adoption._unseal(grant,gh,request,rh,envelope,receiver,bytes.fromhex(call["grant"]["operator_public_key"]),int(time.time()))
    assert hashlib.sha256(selected["public"]).hexdigest()==grant["selected_public_key_hash"]
    key=broker.request({**base,"op":"group_key","network_id":"fixture","group_id":GROUP,"epoch":1,"enrollment_token":token})
    assert len(bytes.fromhex(key))==32 and len(prompts)==1
    assert not vault.is_approved(base["service"]+"/"+base["account"],"fixture",GROUP,1), "Session unlock must not persist a broader epoch approval"


def test_initial_selection_binds_to_actual_hd_child_before_sealing(sealed_request):
    broker,base,unlocked,prompts=begin(sealed_request,selected=False)
    call=sealed_request[2]
    signature=broker.request({**base,"op":"sign","payload":(adoption.GRANT_DOMAIN+core.canonical(call["grant"]["grant"])).hex(),"enrollment_token":unlocked["token"]})
    assert signature==call["grant"]["signature"]
    broker.request({**call,"enrollment_token":unlocked["token"]})
    assert len(prompts)==1


@pytest.mark.parametrize("change",["group","epoch","network","account","token","operation","signature-domain","selected-key","temporary-key"])
def test_changed_scope_never_inherits_the_unlocked_session(sealed_request,change):
    broker,base,unlocked,prompts=begin(sealed_request)
    call={**base,"op":"group_key","network_id":"fixture","group_id":GROUP,"epoch":1,"enrollment_token":unlocked["token"]}
    if change=="group":call["group_id"]="11111111-1111-4111-8111-111111111111"
    elif change=="epoch":call["epoch"]=2
    elif change=="network":call["network_id"]="other-network"
    elif change=="account":call["account"]="unrelated"
    elif change=="token":call["enrollment_token"]="00"*32
    elif change=="operation":call={**base,"op":"create","enrollment_token":unlocked["token"]}
    elif change=="signature-domain":call={**base,"op":"sign","payload":b"syn.agent.group-rollover.v1\0{}".hex(),"enrollment_token":unlocked["token"]}
    else:
        original=sealed_request[2];grant=copy.deepcopy(original["grant"]["grant"])
        if change=="selected-key":grant["selected_public_key_hash"]="12"*32
        else:grant["temporary_public_key"]="12"*32
        call={**base,"op":"sign","payload":(adoption.GRANT_DOMAIN+core.canonical(grant)).hex(),"enrollment_token":unlocked["token"]}
    with pytest.raises((ValueError,KeyError)):broker.request(call)
    assert len(prompts)==1


def test_identical_begin_is_idempotent_and_cannot_extend_expiry(sealed_request):
    broker,base,unlocked,prompts=begin(sealed_request)
    assert broker.request({**base,"op":"enrollment_begin","scope":scope(sealed_request[2])})==unlocked
    changed=scope(sealed_request[2]);changed["duration_seconds"]=1200
    with pytest.raises(ValueError,match="changing its scope"):
        broker.request({**base,"op":"enrollment_begin","scope":changed})
    assert len(prompts)==1


def test_denied_unlock_creates_no_session_or_durable_approval(sealed_request):
    broker,vault,call,_,_=sealed_request;broker.approve=lambda _:False
    base={key:call[key] for key in ("service","account","pin")};before=copy.deepcopy(vault.__dict__)
    with pytest.raises(ValueError,match="declined"):
        broker.request({**base,"op":"enrollment_begin","scope":scope(call)})
    assert broker._enrollment_session is None and vault.__dict__==before


def test_expiry_lock_and_broker_restart_reject_old_bearer(sealed_request,monkeypatch):
    broker,base,unlocked,prompts=begin(sealed_request)
    check={**base,"op":"enrollment_check","enrollment_token":unlocked["token"]}
    assert broker.request(check)["active"] is True
    replacement=core.Authority(sealed_request[1],approve=lambda _:pytest.fail("Old bearer cannot request a new approval"))
    with pytest.raises(ValueError):replacement.request(check)
    with monkeypatch.context() as clock:
        clock.setattr(time,"time",lambda:unlocked["expires_at"]+1)
        with pytest.raises(ValueError):broker.request(check)
    assert broker.request({**check,"op":"enrollment_end"})["active"] is False
    with pytest.raises(ValueError):broker.request(check)
    assert len(prompts)==1


def test_clock_rollback_does_not_extend_live_authorization(sealed_request,monkeypatch):
    broker,base,unlocked,_=begin(sealed_request)
    monkeypatch.setattr(time,"time",lambda:broker._enrollment_session.started-1)
    with pytest.raises(ValueError):broker.request({**base,"op":"enrollment_check","enrollment_token":unlocked["token"]})
