"""Real enrollment codecs with synthetic host, vault and native-store fixtures."""
from __future__ import annotations
import hashlib
import sys
import time
from pathlib import Path
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"host-custody"))
from syn_host_custody import core
from syn.agent import device,enrollment,group,service,group_recovery
from syn.operator import hd_keys,host_custody
from syn.operator import service as operator_service
from syn.operator.adoption_cli import operate
from syn.operator.enrollment import OFFER_DOMAIN
from syn.operator.enrollment_session import EnrollmentAuthorization
from syn_client.operator_protocol import canonical,SynProtocolError
from tests.test_agent import scenario as scenario,adopt,GROUP_ID
from tests.test_windows_host_custody import FakeVault


@pytest.mark.parametrize("interrupted", [False, True])
def test_complete_enrollment_has_one_host_unlock_and_no_copied_phrases(scenario,monkeypatch,interrupted):
    # The existing fixture supplies only synthetic native-home/device/store
    # bindings. Create a distinct standard Operator identity in that fixture.
    operator=scenario["root"]/'hosted-operator';operator.mkdir(mode=0o700)
    created=operator_service.initialize(operator,service="syn.operator",account="single-unlock-fixture",network_id="fixture")
    config_path=operator/'operator.json';operate(config_path,"adoption-init")
    server=operator_service.OperatorServer(config_path)
    values,_=hd_keys._load_operator(server.signer.service,server.signer.account)
    vault=FakeVault();vault.create_identity(server.signer.service+'/'+server.signer.account,values["entropy"],core.public_identity(values["entropy"]))
    prompts=[]
    def native_approval(message):
        prompts.append(message)
        assert len(prompts)==1,"A scoped enrollment step reopened native approval"
        return True
    broker=core.Authority(vault,approve=native_approval)
    monkeypatch.setattr(host_custody,"request",broker.request)
    monkeypatch.setenv("SYN_HOST_CUSTODY_PIPE","SynHostCustody-"+'12'*16)

    agent=scenario["root"]/'hosted-agent';agent.mkdir(mode=0o700)
    device.initialize(agent,service="syn.fixture.agent",account="single-unlock-fixture",
        expected_operator=created["identity"]["base_public_key_hash"],network_id="fixture",group_id=GROUP_ID,
        group_epoch=1,approved_profile=device.PROFILE)
    config,_=device.load_config(agent/'agent.json')
    pulse=operate(config_path,"agent-pulse")
    assert prompts==[],"Public receiver discovery is not a trust-changing decision"
    offer=enrollment.create_offer(config,agent,pulse)
    _,pledge=enrollment.open_offer(operator_service.OperatorServer(config_path),offer,now=int(time.time()))
    scope={"profile":"syn.enrollment-session-scope/1","network_id":"fixture","group_id":GROUP_ID,
        "group_epoch":1,"duration_seconds":900,"targets":[{"temporary_public_key":pledge["temporary_public_key"],
        "offer_sha256":hashlib.sha256(OFFER_DOMAIN+canonical(pledge["offer"])).hexdigest(),"selected_public_key_hash":None}]}
    authorization=EnrollmentAuthorization.begin(config_path,scope)
    assert len(prompts)==1
    candidates=operate(config_path,"agent-reserve",{"offer":offer,"operator_byte":71},authorization=authorization)
    choice=enrollment.choose(config,agent,candidates)
    grant=operate(config_path,"agent-grant",{"offer":offer,"candidates":candidates,"selection":choice},authorization=authorization)
    request=enrollment.prepare(config,agent,grant,now=int(time.time()))
    envelope=operate(config_path,"agent-seal",{"grant":grant,"request":request},authorization=authorization)
    fixture={**scenario,"config":config,"agent":agent}
    adopted=adopt(fixture,grant,request,envelope)
    receipt=operate(config_path,"agent-confirm",{"grant":grant,"key_proof":adopted["key_proof"]},authorization=authorization)
    if interrupted:
        with monkeypatch.context() as failure:
            def transport_lost(*args,**kwargs):
                raise RuntimeError("synthetic group-delivery interruption after the durable fence")
            failure.setattr(group,"_derive_group_key",transport_lost)
            with pytest.raises(RuntimeError):
                operate(config_path,"agent-group",{"grant":grant,"request":request,"group_id":GROUP_ID,"group_epoch":1},authorization=authorization)
        monkeypatch.setattr(group_recovery,"_native_backend",lambda:scenario["backend"])
        monkeypatch.setattr(time,"time",lambda:grant["grant"]["expires_at"]+1)
        recovery_request=group_recovery.prepare(config,agent,receipt,now=int(time.time()))
        group_packet=operate(config_path,"agent-group-recover",{"grant":grant,"original_request":request,
            "receipt":receipt,"request":recovery_request},authorization=authorization)
        group_recovery.adopt(config,agent,receipt,recovery_request,group_packet,now=int(time.time()))
    else:
        group_packet=operate(config_path,"agent-group",{"grant":grant,"request":request,"group_id":GROUP_ID,"group_epoch":1},authorization=authorization)
        group.adopt_group_key(config,agent,grant_packet=grant,request_packet=request,envelope=group_packet,now=int(time.time()))
    activated=service.activate(agent/'agent.json',receipt)
    assert activated["selected_public_key_hash"]==grant["grant"]["selected_public_key_hash"]
    assert activated["cog_execution_authorized"] is False and len(prompts)==1
    authorization.close(config_path)
    with pytest.raises((ValueError,SynProtocolError)):
        operate(config_path,"agent-pulse",authorization=authorization)
    assert len(prompts)==1
