use super::records::prefer_new_duplicate_sender_key;
use super::*;

impl<C> GroupManager<C>
where
    C: GroupPayloadCodec,
{
    pub(super) fn send_sender_key_message<R>(
        &mut self,
        session_manager: &mut SessionManager,
        ctx: &mut ProtocolContext<'_, R>,
        record: &GroupRecord,
        body: Vec<u8>,
    ) -> Result<GroupPreparedSend>
    where
        R: RngCore + CryptoRng,
    {
        let mut remote = GroupPreparedPublish::empty();
        let local_device = session_manager.local_device_pubkey();
        let id = SenderKeyRecordId::new(
            record.group_id.clone(),
            self.local_owner_pubkey,
            local_device,
        );
        let devices = Self::group_recipient_devices(record, session_manager);
        let previous = self
            .sender_keys
            .get(&id)
            .and_then(|s| s.delivery_state.as_ref());
        let force_rotate = self.local_sender_key_has_removed_recipients(record, local_device)
            || self.device_removal_requires_rotation(&id, &devices);
        let digest = Self::group_roster_digest(record)?;
        let first_delivery = previous.is_none();
        let roster_changed = previous.is_some_and(|state| state.roster_digest != digest);
        let new_local_siblings: Vec<DevicePubkey> =
            match (previous, devices.get(&self.local_owner_pubkey)) {
                (Some(prev), Some(cur)) => {
                    let old = prev.device_rosters.get(&self.local_owner_pubkey);
                    cur.iter()
                        .copied()
                        .filter(|d| *d != local_device && old.is_none_or(|o| !o.contains(d)))
                        .collect()
                }
                _ => Vec::new(),
            };
        let new_remote_devices: Vec<(OwnerPubkey, Vec<DevicePubkey>)> = match previous {
            Some(prev) => record
                .remote_members(self.local_owner_pubkey)
                .into_iter()
                .filter_map(|owner| {
                    let cur = devices.get(&owner)?;
                    let old = prev.device_rosters.get(&owner);
                    let added: Vec<DevicePubkey> = cur
                        .iter()
                        .copied()
                        .filter(|d| old.is_none_or(|o| !o.contains(d)))
                        .collect();
                    (!added.is_empty()).then_some((owner, added))
                })
                .collect(),
            None => Vec::new(),
        };
        let (distribution, rotated) =
            self.ensure_local_sender_key_record(ctx, record, local_device, force_rotate)?;
        let recipients: BTreeSet<_> = self
            .sender_key_distribution_recipients(
                record,
                local_device,
                distribution.key_id,
                record.remote_members(self.local_owner_pubkey),
            )
            .into_iter()
            .collect();
        if !recipients.is_empty() {
            remote = self.fanout_sender_key_distribution(
                session_manager,
                ctx,
                recipients.iter().copied().collect(),
                &distribution,
            )?;
        }
        if !rotated {
            let added_targets: Vec<_> = new_remote_devices
                .into_iter()
                .filter(|(owner, _)| !recipients.contains(owner))
                .collect();
            if !added_targets.is_empty() {
                let extra = self.fanout_sender_key_distribution_to_devices(
                    session_manager,
                    ctx,
                    added_targets,
                    &distribution,
                )?;
                merge_group_prepared_publish(&mut remote, extra);
            }
        }
        let mut local_sibling = GroupPreparedPublish::empty();
        if first_delivery || roster_changed {
            local_sibling = self.local_sibling_sync(session_manager, ctx, record)?;
        } else if !new_local_siblings.is_empty() {
            local_sibling = self.local_sibling_sync_devices(
                session_manager,
                ctx,
                record,
                Some(new_local_siblings.clone()),
            )?;
        }
        if first_delivery || rotated || !new_local_siblings.is_empty() {
            let key_devices = (!first_delivery && !rotated).then_some(new_local_siblings);
            let key = self.local_sibling_sender_key_distribution_for(
                session_manager,
                ctx,
                key_devices,
                &distribution,
            )?;
            merge_group_prepared_publish(&mut local_sibling, key);
        }
        let sender_record = self
            .sender_keys
            .get_mut(&id)
            .ok_or_else(|| group_error("missing local sender-key record"))?;
        sender_record.delivery_state = Some(crate::GroupSenderDeliveryState {
            key_id: distribution.key_id,
            roster_digest: digest,
            device_rosters: devices,
        });
        let key_id = sender_record
            .latest_key_id
            .ok_or_else(|| group_error("missing local sender-key id"))?;
        let state = sender_record
            .states
            .get_mut(&key_id)
            .ok_or_else(|| group_error("missing local sender-key state"))?;
        let plaintext = self.payload_codec.encode_sender_key_plaintext(
            encode_context(session_manager, ctx),
            &GroupSenderKeyPlaintext {
                group_id: record.group_id.clone(),
                revision: record.revision,
                body,
            },
        )?;
        let plan = state.plan_encrypt(&plaintext)?;
        let message_number = plan.message_number;
        let ciphertext = plan.ciphertext.clone();
        state.apply_encrypt(plan);
        let signer_secret_key = sender_record
            .sender_event_secret_key
            .ok_or_else(|| group_error("missing local sender-event secret key"))?;

        let sender_key_message = GroupSenderKeyMessageEnvelope {
            group_id: record.group_id.clone(),
            sender_event_pubkey: sender_record.sender_event_pubkey,
            signer_secret_key,
            key_id,
            message_number,
            encrypted_header: None,
            created_at: ctx.now,
            ciphertext,
        };
        remote.sender_key_messages.push(sender_key_message);

        Ok(GroupPreparedSend {
            group_id: record.group_id.clone(),
            remote,
            local_sibling,
        })
    }

    fn group_roster_digest(group: &GroupRecord) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        Ok(Sha256::digest(serde_json::to_vec(&group.snapshot())?).into())
    }

    fn group_recipient_devices(
        group: &GroupRecord,
        sessions: &SessionManager,
    ) -> BTreeMap<OwnerPubkey, BTreeSet<DevicePubkey>> {
        group
            .members
            .iter()
            .filter_map(|owner| {
                let roster = sessions.roster(*owner)?;
                Some((
                    *owner,
                    roster
                        .devices()
                        .iter()
                        .map(|entry| entry.device_pubkey)
                        .collect(),
                ))
            })
            .collect()
    }

    fn device_removal_requires_rotation(
        &self,
        id: &SenderKeyRecordId,
        current: &BTreeMap<OwnerPubkey, BTreeSet<DevicePubkey>>,
    ) -> bool {
        let Some(sender) = self.sender_keys.get(id) else {
            return false;
        };
        sender.delivery_state.as_ref().is_none_or(|old| {
            Some(old.key_id) != sender.latest_key_id
                || old.device_rosters.iter().any(|(owner, devices)| {
                    current.get(owner).is_none_or(|now| !devices.is_subset(now))
                })
        })
    }

    pub(super) fn remember_local_roster_sync(
        &mut self,
        record: &GroupRecord,
        local_device: DevicePubkey,
    ) -> Result<()> {
        let id = SenderKeyRecordId::new(
            record.group_id.clone(),
            self.local_owner_pubkey,
            local_device,
        );
        if let Some(delivery) = self
            .sender_keys
            .get_mut(&id)
            .and_then(|sender| sender.delivery_state.as_mut())
        {
            delivery.roster_digest = Self::group_roster_digest(record)?;
        }
        Ok(())
    }

    fn remember_bootstrap(
        &mut self,
        group: &GroupRecord,
        sessions: &SessionManager,
        key_id: u32,
    ) -> Result<()> {
        let id = SenderKeyRecordId::new(
            group.group_id.clone(),
            self.local_owner_pubkey,
            sessions.local_device_pubkey(),
        );
        let sender = self
            .sender_keys
            .get_mut(&id)
            .ok_or_else(|| group_error("missing sender-key record"))?;
        sender.delivery_state = Some(crate::GroupSenderDeliveryState {
            key_id,
            roster_digest: Self::group_roster_digest(group)?,
            device_rosters: Self::group_recipient_devices(group, sessions),
        });
        Ok(())
    }

    pub(super) fn prepare_sender_key_bootstrap<R>(
        &mut self,
        session_manager: &mut SessionManager,
        ctx: &mut ProtocolContext<'_, R>,
        record: &GroupRecord,
        prepared: GroupPreparedSend,
    ) -> Result<GroupPreparedSend>
    where
        R: RngCore + CryptoRng,
    {
        let local_device = session_manager.local_device_pubkey();
        let id = SenderKeyRecordId::new(
            record.group_id.clone(),
            self.local_owner_pubkey,
            local_device,
        );
        let rotate = self.device_removal_requires_rotation(
            &id,
            &Self::group_recipient_devices(record, session_manager),
        );
        self.prepare_sender_key_distribution(session_manager, ctx, record, prepared, rotate)
    }

    pub(super) fn prepare_sender_key_rotation<R>(
        &mut self,
        session_manager: &mut SessionManager,
        ctx: &mut ProtocolContext<'_, R>,
        record: &GroupRecord,
        prepared: GroupPreparedSend,
    ) -> Result<GroupPreparedSend>
    where
        R: RngCore + CryptoRng,
    {
        self.prepare_sender_key_distribution(session_manager, ctx, record, prepared, true)
    }

    fn prepare_sender_key_distribution<R>(
        &mut self,
        session_manager: &mut SessionManager,
        ctx: &mut ProtocolContext<'_, R>,
        record: &GroupRecord,
        mut prepared: GroupPreparedSend,
        force_rotate: bool,
    ) -> Result<GroupPreparedSend>
    where
        R: RngCore + CryptoRng,
    {
        let local_device = session_manager.local_device_pubkey();
        let (distribution, _) =
            self.ensure_local_sender_key_record(ctx, record, local_device, force_rotate)?;
        let remote = self.fanout_sender_key_distribution(
            session_manager,
            ctx,
            record.remote_members(self.local_owner_pubkey),
            &distribution,
        )?;
        merge_group_prepared_publish(&mut prepared.remote, remote);
        let local =
            self.local_sibling_sender_key_distribution(session_manager, ctx, &distribution)?;
        merge_group_prepared_publish(&mut prepared.local_sibling, local);
        self.remember_bootstrap(record, session_manager, distribution.key_id)?;
        Ok(prepared)
    }

    pub(super) fn ensure_local_sender_key_record<R>(
        &mut self,
        ctx: &mut ProtocolContext<'_, R>,
        record: &GroupRecord,
        local_device: DevicePubkey,
        force_rotate: bool,
    ) -> Result<(SenderKeyDistribution, bool)>
    where
        R: RngCore + CryptoRng,
    {
        let id = SenderKeyRecordId::new(
            record.group_id.clone(),
            self.local_owner_pubkey,
            local_device,
        );
        let mut created_or_rotated = force_rotate;
        if !self.sender_keys.contains_key(&id) {
            let sender_event_secret_key = random_secret_key_bytes(ctx.rng)?;
            let sender_event_pubkey = device_pubkey_from_secret_bytes(&sender_event_secret_key)?;
            let sender_record = SenderKeyRecord {
                group_id: record.group_id.clone(),
                sender_owner: self.local_owner_pubkey,
                sender_device: local_device,
                sender_event_pubkey,
                sender_event_secret_key: Some(sender_event_secret_key),
                latest_key_id: None,
                states: BTreeMap::new(),
                distribution_history: BTreeMap::new(),
                distributed_to: BTreeMap::new(),
                repair_snapshots: Vec::new(),
                delivery_state: None,
            };
            self.sender_event_index
                .insert(sender_event_pubkey, sender_record.id());
            self.sender_keys.insert(id.clone(), sender_record);
            created_or_rotated = true;
        }

        let sender_record = self
            .sender_keys
            .get_mut(&id)
            .ok_or_else(|| group_error("missing local sender-key record"))?;
        let mut new_distribution = None;
        if force_rotate || sender_record.latest_key_id.is_none() {
            let key_id = random_key_id(ctx);
            let mut chain_key = [0u8; 32];
            ctx.rng.fill_bytes(&mut chain_key);
            sender_record
                .states
                .insert(key_id, SenderKeyState::new(key_id, chain_key, 0));
            sender_record.latest_key_id = Some(key_id);
            new_distribution = Some(SenderKeyDistribution {
                group_id: record.group_id.clone(),
                key_id,
                sender_event_pubkey: sender_record.sender_event_pubkey,
                chain_key,
                iteration: 0,
                created_at: ctx.now,
            });
            created_or_rotated = true;
        }

        let key_id = sender_record
            .latest_key_id
            .ok_or_else(|| group_error("missing local sender-key id"))?;
        let state = sender_record
            .states
            .get(&key_id)
            .ok_or_else(|| group_error("missing local sender-key state"))?;
        let distribution = new_distribution.unwrap_or_else(|| SenderKeyDistribution {
            group_id: record.group_id.clone(),
            key_id,
            sender_event_pubkey: sender_record.sender_event_pubkey,
            chain_key: state.chain_key(),
            iteration: state.iteration(),
            created_at: ctx.now,
        });
        if created_or_rotated {
            sender_record
                .distribution_history
                .insert(distribution.key_id, distribution.clone());
        }
        Ok((distribution, created_or_rotated))
    }

    pub(super) fn fanout_sender_key_distribution<R>(
        &mut self,
        session_manager: &mut SessionManager,
        ctx: &mut ProtocolContext<'_, R>,
        recipients: Vec<OwnerPubkey>,
        distribution: &SenderKeyDistribution,
    ) -> Result<GroupPreparedPublish>
    where
        R: RngCore + CryptoRng,
    {
        let prepared = self.fanout_payload(
            session_manager,
            ctx,
            &distribution.group_id,
            recipients.clone(),
            &GroupPairwiseCommand::SenderKeyDistribution {
                distribution: distribution.clone(),
            },
        )?;
        self.record_sender_key_repair_snapshot(
            &distribution.group_id,
            session_manager.local_device_pubkey(),
            distribution,
            &recipients,
        );
        self.mark_sender_key_distribution_recipients(
            &distribution.group_id,
            session_manager.local_device_pubkey(),
            distribution.key_id,
            recipients,
        );
        Ok(prepared)
    }

    fn fanout_sender_key_distribution_to_devices<R>(
        &mut self,
        session_manager: &mut SessionManager,
        ctx: &mut ProtocolContext<'_, R>,
        targets: Vec<(OwnerPubkey, Vec<DevicePubkey>)>,
        distribution: &SenderKeyDistribution,
    ) -> Result<GroupPreparedPublish>
    where
        R: RngCore + CryptoRng,
    {
        let owners: Vec<_> = targets.iter().map(|(owner, _)| *owner).collect();
        let targets = targets.into_iter().map(|(o, d)| (o, Some(d))).collect();
        let prepared = self.fanout_payload_to_targets(
            session_manager,
            ctx,
            targets,
            &GroupPairwiseCommand::SenderKeyDistribution {
                distribution: distribution.clone(),
            },
        )?;
        self.record_sender_key_repair_snapshot(
            &distribution.group_id,
            session_manager.local_device_pubkey(),
            distribution,
            &owners,
        );
        Ok(prepared)
    }

    pub(super) fn local_sibling_sender_key_distribution<R>(
        &mut self,
        session_manager: &mut SessionManager,
        ctx: &mut ProtocolContext<'_, R>,
        distribution: &SenderKeyDistribution,
    ) -> Result<GroupPreparedPublish>
    where
        R: RngCore + CryptoRng,
    {
        self.local_sibling_sender_key_distribution_for(session_manager, ctx, None, distribution)
    }

    fn local_sibling_sender_key_distribution_for<R>(
        &mut self,
        session_manager: &mut SessionManager,
        ctx: &mut ProtocolContext<'_, R>,
        devices: Option<Vec<DevicePubkey>>,
        distribution: &SenderKeyDistribution,
    ) -> Result<GroupPreparedPublish>
    where
        R: RngCore + CryptoRng,
    {
        let prepared = self.local_sibling_payload_for(
            session_manager,
            ctx,
            devices,
            &GroupPairwiseCommand::SenderKeyDistribution {
                distribution: distribution.clone(),
            },
        )?;
        let intended_for_local_sibling = !prepared.deliveries.is_empty()
            || !prepared.invite_responses.is_empty()
            || !prepared.relay_gaps.is_empty()
            || !prepared.pending_fanouts.is_empty();
        if intended_for_local_sibling {
            self.record_sender_key_repair_snapshot(
                &distribution.group_id,
                session_manager.local_device_pubkey(),
                distribution,
                &[self.local_owner_pubkey],
            );
        }
        Ok(prepared)
    }

    pub(super) fn observe_sender_key_distribution(
        &mut self,
        sender_owner: OwnerPubkey,
        sender_device: DevicePubkey,
        distribution: SenderKeyDistribution,
    ) -> Result<()> {
        let group = self.group_record(&distribution.group_id)?.clone();
        if !group.protocol.is_sender_key_v1() {
            return Ok(());
        }
        group.ensure_member(sender_owner)?;

        let id = SenderKeyRecordId::new(distribution.group_id.clone(), sender_owner, sender_device);
        if let Some(existing_id) = self
            .sender_event_index
            .get(&distribution.sender_event_pubkey)
            .cloned()
            .filter(|existing_id| *existing_id != id)
        {
            let prefer_new = self
                .sender_keys
                .get(&existing_id)
                .map(|existing| {
                    let incoming = SenderKeyRecord {
                        group_id: distribution.group_id.clone(),
                        sender_owner,
                        sender_device,
                        sender_event_pubkey: distribution.sender_event_pubkey,
                        sender_event_secret_key: None,
                        latest_key_id: Some(distribution.key_id),
                        states: BTreeMap::new(),
                        distribution_history: BTreeMap::new(),
                        distributed_to: BTreeMap::new(),
                        repair_snapshots: Vec::new(),
                        delivery_state: None,
                    };
                    prefer_new_duplicate_sender_key(self.local_owner_pubkey, existing, &incoming)
                })
                .unwrap_or(true);
            if prefer_new {
                self.sender_keys.remove(&existing_id);
            } else {
                return Ok(());
            }
        }
        let record = self
            .sender_keys
            .entry(id.clone())
            .or_insert_with(|| SenderKeyRecord {
                group_id: distribution.group_id.clone(),
                sender_owner,
                sender_device,
                sender_event_pubkey: distribution.sender_event_pubkey,
                sender_event_secret_key: None,
                latest_key_id: None,
                states: BTreeMap::new(),
                distribution_history: BTreeMap::new(),
                distributed_to: BTreeMap::new(),
                repair_snapshots: Vec::new(),
                delivery_state: None,
            });
        if record.sender_event_pubkey != distribution.sender_event_pubkey {
            self.sender_event_index.remove(&record.sender_event_pubkey);
            record.sender_event_pubkey = distribution.sender_event_pubkey;
        }
        self.sender_event_index
            .insert(distribution.sender_event_pubkey, id);
        // A repair can replay several historical keys. Learning a new chain
        // selects it for the next frontier probe. Replaying a known chain must
        // not change that preference or trigger another linked-device forward.
        if record.latest_key_id.is_none() || !record.states.contains_key(&distribution.key_id) {
            record.latest_key_id = Some(distribution.key_id);
        }
        let known = record.distribution_history.get(&distribution.key_id);
        match (known, record.states.get_mut(&distribution.key_id)) {
            (Some(known), Some(state)) => {
                // Copies of one distribution are made at different chain
                // positions and arrive in any order. An earlier copy opens the
                // messages before the first position this device learned.
                if state.extend_backwards(
                    known.iteration,
                    &known.chain_key,
                    distribution.iteration,
                    &distribution.chain_key,
                ) {
                    record
                        .distribution_history
                        .insert(distribution.key_id, distribution);
                }
            }
            _ => {
                record
                    .distribution_history
                    .entry(distribution.key_id)
                    .or_insert_with(|| distribution.clone());
                record.states.entry(distribution.key_id).or_insert_with(|| {
                    SenderKeyState::new(
                        distribution.key_id,
                        distribution.chain_key,
                        distribution.iteration,
                    )
                });
            }
        }
        Ok(())
    }

    pub(super) fn sender_key_distribution_recipients(
        &self,
        group: &GroupRecord,
        local_device: DevicePubkey,
        key_id: u32,
        candidates: Vec<OwnerPubkey>,
    ) -> Vec<OwnerPubkey> {
        let id = SenderKeyRecordId::new(
            group.group_id.clone(),
            self.local_owner_pubkey,
            local_device,
        );
        let Some(record) = self.sender_keys.get(&id) else {
            return candidates;
        };
        let distributed = record.distributed_to.get(&key_id);
        candidates
            .into_iter()
            .filter(|recipient| {
                group.members.contains(recipient)
                    && distributed.is_none_or(|owners| !owners.contains(recipient))
            })
            .collect()
    }

    pub(super) fn local_sender_key_has_removed_recipients(
        &self,
        group: &GroupRecord,
        local_device: DevicePubkey,
    ) -> bool {
        let id = SenderKeyRecordId::new(
            group.group_id.clone(),
            self.local_owner_pubkey,
            local_device,
        );
        let Some(record) = self.sender_keys.get(&id) else {
            return false;
        };
        let Some(key_id) = record.latest_key_id else {
            return false;
        };
        record
            .distributed_to
            .get(&key_id)
            .is_some_and(|recipients| {
                recipients
                    .iter()
                    .any(|owner| !group.members.contains(owner))
            })
    }

    pub(super) fn mark_sender_key_distribution_recipients(
        &mut self,
        group_id: &str,
        local_device: DevicePubkey,
        key_id: u32,
        recipients: Vec<OwnerPubkey>,
    ) {
        if recipients.is_empty() {
            return;
        }
        let id =
            SenderKeyRecordId::new(group_id.to_string(), self.local_owner_pubkey, local_device);
        if let Some(record) = self.sender_keys.get_mut(&id) {
            record
                .distributed_to
                .entry(key_id)
                .or_default()
                .extend(recipients);
        }
    }

    pub(super) fn record_sender_key_repair_snapshot(
        &mut self,
        group_id: &str,
        local_device: DevicePubkey,
        distribution: &SenderKeyDistribution,
        recipients: &[OwnerPubkey],
    ) {
        if recipients.is_empty() {
            return;
        }
        let id =
            SenderKeyRecordId::new(group_id.to_string(), self.local_owner_pubkey, local_device);
        let Some(record) = self.sender_keys.get_mut(&id) else {
            return;
        };

        let mut recipients = recipients.to_vec();
        recipients.sort_unstable();
        recipients.dedup();
        if record.repair_snapshots.iter().any(|snapshot| {
            snapshot.key_id == distribution.key_id
                && snapshot.distribution.iteration == distribution.iteration
                && snapshot.recipients == recipients
        }) {
            return;
        }
        record.repair_snapshots.push(GroupSenderKeyRepairSnapshot {
            key_id: distribution.key_id,
            distribution: distribution.clone(),
            recipients,
        });
    }

    pub(super) fn group_record(&self, group_id: &str) -> Result<&GroupRecord> {
        self.groups
            .get(group_id)
            .ok_or_else(|| group_error(format!("unknown group `{group_id}`")))
    }
}
