-- A version before this migration refuses every firewall write on a host whose stored state holds a
-- port rule with port 0. Those rules and the two other_protocols settings leave the stored state,
-- and _revision moves in the same statement so hosts get the new state (rule of 000103).
--
-- A trace policy set to 'full' reads as 'standard' again after the next up. Same lock_timeout
-- rationale as the up migration.
SET lock_timeout = '5s';

UPDATE agents
SET desired_state = jsonb_set(
        CASE WHEN jsonb_typeof(desired_state -> 'port_policies') = 'array'
             THEN jsonb_set(desired_state, '{port_policies}',
                            jsonb_path_query_array(desired_state, '$.port_policies[*] ? (@.port != 0)'))
             ELSE desired_state END
            #- '{port_policy_config,other_protocols_ingress}'
            #- '{port_policy_config,other_protocols_egress}',
        '{_revision}',
        to_jsonb(GREATEST(
            COALESCE((desired_state ->> '_revision')::numeric, 0) + 1,
            (extract(epoch FROM clock_timestamp()) * 1000000000)::numeric
        )::bigint::text))
WHERE jsonb_typeof(desired_state) = 'object'
  AND (jsonb_path_exists(desired_state, '$.port_policies[*] ? (@.port == 0)')
       OR desired_state -> 'port_policy_config' ?| ARRAY['other_protocols_ingress', 'other_protocols_egress']);

ALTER TABLE ebpf_trace_policies
    DROP COLUMN IF EXISTS enforcement_coverage;

RESET lock_timeout;
