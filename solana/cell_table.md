| C01 | register_output_root valid | PASS | ok=true root_stored=true bridge_block=300 |
| C02 | register no signatures | PASS | err=InsufficientBaseSignatures (12302) |
| C03 | register wrong signer | PASS | err=InsufficientBaseSignatures (12302) |
| C04 | register sig over mutated leaf_count | PASS | err=InsufficientBaseSignatures (12302) |
| C05 | register same block twice | PASS | first_ok=true second_err=custom 0x0 (0) |
| C06 | register misaligned block 301 | PASS | err=IncorrectBlockNumber (12502) |
| C07 | threshold-2: 1 sig fail, dup sig fail, 2 sigs ok | PASS | one=InsufficientBaseSignatures (12302) dup=InsufficientBaseSignatures (12302) two_ok=true |
| C08 | partner threshold: missing fail, wrong cfg fail, valid ok | PASS | missing=InsufficientPartnerSignatures (12303) wrongcfg=ConstraintSeeds (2006) ok=true |
| C09 | prove valid 1-leaf | PASS | ok=true executed=false |
| C16 | prove replay same message | PASS | err=custom 0x0 (0) |
| C10 | prove valid 5-leaf MMR idx2 | PASS | ok=true err=null |
| C11 | prove mutated proof element | PASS | err=InvalidProof (12400) |
| C12 | prove mutated amount (hash mismatch / proof mismatch) | PASS | a=InvalidMessageHash (12500) b=InvalidProof (12400) |
| C13 | prove wrong nonce | PASS | err=InvalidProof (12400) |
| C14 | prove extra/missing proof elements | PASS | extra=UnusedProofElementsRemaining (12406) missing=InsufficientProofElementsForOtherMountainPeaks (12405) |
| C15 | prove with bridge account as output_root | PASS | err=AccountDiscriminatorMismatch (3002) |
| C45a | MMR cross-index proof reuse | PASS | err=InvalidProof (12400) |
| C45b | prove against empty MMR root | PASS | register_ok=true prove_err=InvalidProof (12400) |
| C17 | relay SOL finalize exact | PASS | ok=true recipient_delta=2000000000 vault_delta=2000000000 |
| C20 | relay replay | PASS | err=AlreadyExecuted (12501) |
| C18 | relay SOL substituted to / vault | PASS | to=IncorrectTo (12604) vault=IncorrectSolVault (12605) |
| C19 | relay SOL insufficient vault fails, retryable after funding | PASS | fail=custom 0x1 (1) executed_after_fail=false retry_ok=true |
| C39 | SOL vault rent gap: partial drain + epoch-warp rent observation | PASS | partial_ok=true partial_err=null vault_after_partial=889880 vault_after_10_epochs=889880 relay_after_warp_ok=true relay_after_warp_err=null |
| C21 | bridge_spl lock exact + gas | PASS | ok=true vault=1000000 msg_amount=1000000 gas_delta=125000 nonce=0 |
| C22 | finalize SPL release exact | PASS | ok=true recip=400000 vault=600000 |
| C23 | SPL finalize substitutions + over-release | PASS | p2_ok=true p3_ok=true mint=MintDoesNotMatchLocalToken (12600) vault=IncorrectTokenVault (12602) to=TokenAccountDoesNotMatchTo (12601) over=custom 0x1 (1) |
| C24 | transfer-fee 1% lock credits net 990,000 | PASS | ok=true vault=990000 msg=990000 err=null |
| C25 | wrap_token creates mint + registration message | PASS | ok=true mint_auth_is_mint=true sender_is_bridge=true abi_ok=true err=null |
| C26 | wrap_token identical re-register | PASS | err=custom 0x0 (0) |
| C27 | wrap same remote_token different scaler (duplicate registration) | PASS | ok=true different_mint=true |
| C28 | wrap scaler_exponent=200 accepted on Solana | PASS | ok=true err=null |
| C29 | wrapped finalize mints exact | PASS | ok=true recip=500000000 supply=500000000 err=null |
| C30 | wrapped finalize with lookalike mint (copied metadata) | PASS | err=MintIsNotWrappedTokenPda (12705) |
| C31 | bridge_wrapped_token burns exact, remote from metadata | PASS | ok=true supply 800000000->600000000 remote=1111111111166b7fe7bd91427724b487980afc69 err=null |
| C32 | bridge_spl rejects wrapped mint | PASS | err=MintIsWrappedToken (12603) |
| C33 | bridge_wrapped_token rejects classic SPL mint | PASS | err=MintIsNotFromToken2022 (12704) |
| C34 | bridge_call registration spoof has sender != bridge program | PASS | ok=true sender=FgE6EHxTu2gdLbN5LZadRSYKYxzqqaAb8B6sKoTYmeVC |
| C35a | relay CPI spends tx signer's SOL (signer confusion) | PASS | ok=true attacker_delta=1000000000 relayer_delta=1000005000 (1 SOL + fee) err=null |
| C35b | control: CPI-authority signer spends authority funds | PASS | ok=true authority_bal=1000000000 |
| C35c | control: non-signer third-party signer meta fails | PASS | err=TransactionErrorInstructionError { index: 1, error: PrivilegeEscalation } executed=false |
| C36a | self-CPI relay->bridge_call reentry | PASS | relay_ok=true err=null outgoing_created=true sender=Aby5trFhkETRTDPxggLCAsnZEsQhBaoCoRR7CusUQHvn |
| C36b | reentry relay->relay other message (nested execute) | PASS | relay_ok=true err=null user_delta=3000 outer_executed=true inner_executed=true |
| C37a | paused: register + bridge_sol blocked | PASS | register=BridgePaused (12000) bridge_sol=BridgePaused (12000) |
| C37b | paused: relay blocked (exits frozen too) | PASS | err=BridgePaused (12000) |
| C38a | gas exact 125,000; window refresh keeps fee at min | PASS | delta=125000 delta_after_warp=125000 fee=1 |
| C38b | gas target=0 panics after window expiry with usage | PASS | first_ok=true err=TransactionErrorInstructionError { index: 1, error: ProgramFailedToComplete } logs_tail=Program log: panicked at programs/bridge/src/common/state/bridge.rs:137:34: attempt to divide by zero / Program HN... |
| C40 | buffered prove: unauthorized append fails, chunks ok, over-capacity fails, prove ok + buffer closed | PASS | init=true unauth=BufferUnauthorizedAppend (12201) over=AccountDidNotSerialize (3004) prove_ok=true buffer_closed=true prove_err=null |
| C41 | call buffer: over-capacity append fails, bridge_call_buffered ok + buffer closed | PASS | init=true over=AccountDidNotSerialize (3004) bc_ok=true data_len=60 bc_err=null |
| C43 | prove message with is_signer byte = 2 | PASS | err=TransactionErrorInstructionError { index: 1, error: InstructionErrorBorshIO { msg: "Unknown" } } logs_tail=Program log: ProgramError occurred. Error Code: BorshIoError("Invalid bool representation: 2"). Error Number:... |
| C44 | prove message with trailing byte (observe) | PASS | prove_ok=false prove_err=TransactionErrorInstructionError { index: 1, error: InstructionErrorBorshIO { msg: "Unknown" } } relay_ok=false |
| C46 | relay nonexistent / outgoing-as-incoming; prove vs fake root | PASS | r1=AccountNotInitialized (3012) r2=AccountDiscriminatorMismatch (3002) prove=AccountNotInitialized (3012) |
| C47 | wrapped 9dp mint/burn 1.5 tokens exact round trip | PASS | mint_ok=true burn_ok=true supply=0 |
| C49 | bridge_sol zero amount creates message | PASS | ok=true amount=0 |
| C48 | base_relayer pay_for_relay: exact cost, dup ok, fake outgoing ok, limits enforced | PASS | cost=1000000 mtr_nonce=0 dup_ok=true fake_ok=true low=GasLimitTooLow (12200) high=GasLimitExceeded (12201) wrong_recv=IncorrectGasFeeReceiver (12300) |
| C50 | CPI-originated bridge_sol spends tx signer's SOL (reentry primitive) | PASS | ok=true vault_delta=1000000000 sender_is_relayer=true err=null |
| C51 | bridge_spl on transfer-hook mint: no bridge screening (fails in token hook path) | PASS | mint_ok=true lock_err=TransactionErrorInstructionError { index: 1, error: MissingAccount } logs_tail=Program TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb consumed 6270 of 1350944 compute units / Program TokenzQdBNbLqP5VEh... |
| C52 | guardian setters accept target=0 and pause via instructions | PASS | set_target_ok=true target=0 set_pause_ok=true paused=true bridge_sol=BridgePaused (12000) |
| C53 | partner old+new rotation sigs count once (threshold 2 fails) | PASS | err=InsufficientPartnerSignatures (12303) |
| C54 | outgoing salt reuse fails init | PASS | first_ok=true second=custom 0x0 (0) |
| C56 | transfer+call atomicity: failing ix reverts transfer | PASS | err=custom 0x1 (1) recipient_bal=0 executed=false |
| C57 | base_relayer zero denominator/target panics in pay_for_relay | PASS | denom0_ok=false denom0_tail=Program g1et5VenhfJHJwsdJsDbxWZuotD5H4iELNG61kS4fb9 consumed 14325 of 1399850 compute units / Program g1et5VenhfJHJwsdJsDbxWZuotD5H4iELNG61kS4fb9 failed: SBF program panicked target0_ok=false ... |