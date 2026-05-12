/**
 * Drug safety service.
 *
 * Runs BEFORE prescription sign:
 *   1. Drug-drug interactions via drug_interactions table.
 *   2. Patient-allergy hits via medicine_allergen_map x patient_allergies.
 *
 * Doctor must `acknowledged_interaction_ids` for any CRITICAL/MAJOR hits.
 */
import type { PoolClient } from 'pg';

export interface InteractionHit {
  id: string;
  severity: 'minor' | 'moderate' | 'major' | 'critical';
  medicine_a: string;
  medicine_b: string;
  clinical_effect: string;
  management_advice: string | null;
}

export interface AllergyHit {
  patient_allergy_id: string;
  allergy_name: string;
  severity: 'mild' | 'moderate' | 'severe' | 'life_threatening';
  medicine_code: string;
}

export async function checkInteractions(
  client: PoolClient,
  medicineCodes: string[],
): Promise<InteractionHit[]> {
  if (medicineCodes.length < 2) return [];
  // Canonical pair ordering matches the CHECK constraint on drug_interactions.
  const pairs: Array<[string, string]> = [];
  for (let i = 0; i < medicineCodes.length; i++) {
    for (let j = i + 1; j < medicineCodes.length; j++) {
      const a = medicineCodes[i]!;
      const b = medicineCodes[j]!;
      const [lo, hi] = a < b ? [a, b] : [b, a];
      pairs.push([lo, hi]);
    }
  }
  const params: unknown[] = [];
  const clauses = pairs.map((p, idx) => {
    params.push(p[0], p[1]);
    return `(medicine_a_code = $${idx * 2 + 1} AND medicine_b_code = $${idx * 2 + 2})`;
  });
  const { rows } = await client.query<InteractionHit>(
    `SELECT id, severity, medicine_a_code AS medicine_a, medicine_b_code AS medicine_b,
            clinical_effect, management_advice
     FROM drug_interactions WHERE ${clauses.join(' OR ')}`,
    params,
  );
  return rows;
}

export async function checkAllergies(
  client: PoolClient,
  patientId: string,
  medicineCodes: string[],
): Promise<AllergyHit[]> {
  if (medicineCodes.length === 0) return [];
  const { rows } = await client.query<AllergyHit>(
    `SELECT pa.id AS patient_allergy_id, pa.allergy_name, pa.severity, mam.medicine_code
     FROM patient_allergies pa
     JOIN medicine_allergen_map mam ON mam.allergen_code = pa.allergen_code
     WHERE pa.patient_id = $1 AND mam.medicine_code = ANY($2::text[])`,
    [patientId, medicineCodes],
  );
  return rows;
}
