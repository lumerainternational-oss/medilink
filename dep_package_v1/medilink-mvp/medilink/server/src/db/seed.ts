/**
 * Seed script — populates reference tables and a tiny demo dataset.
 *
 * Run AFTER migrations:  pnpm seed
 */
import { pool } from './client.js';
import { logger } from '../config/logger.js';

async function seed() {
  // -- Medicines (sample subset of DRAP master list) ------------------------
  const meds = [
    ['MED-PCM-500', 'Paracetamol 500mg', 'tablet', false, false, null],
    ['MED-IBU-400', 'Ibuprofen 400mg', 'tablet', false, false, null],
    ['MED-AMX-500', 'Amoxicillin 500mg', 'capsule', false, false, null],
    ['MED-WAR-5',   'Warfarin 5mg', 'tablet', false, true,  null],
    ['MED-AAS-75',  'Aspirin 75mg', 'tablet', false, false, null],
    ['MED-MOR-10',  'Morphine 10mg/ml', 'injection', true,  true, 10],
    ['MED-DIA-10',  'Diazepam 10mg', 'tablet', true,  true,  30],
    ['MED-CIP-500', 'Ciprofloxacin 500mg', 'tablet', false, false, null],
    ['MED-PEN-V',   'Penicillin V 500mg', 'tablet', false, false, null],
    ['MED-MET-500', 'Metformin 500mg', 'tablet', false, false, null],
  ];
  for (const [code, name, form, controlled, requires2fa, maxQty] of meds) {
    await pool.query(
      `INSERT INTO medicines
         (medicine_code, generic_name, form, is_controlled, requires_2fa, max_dispense_quantity, max_dispense_unit)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       ON CONFLICT (medicine_code) DO NOTHING`,
      [code, name, form, controlled, requires2fa, maxQty, maxQty ? 'units' : null],
    );
  }
  logger.info({ count: meds.length }, 'seeded medicines');

  // -- Drug-drug interactions ----------------------------------------------
  const interactions: Array<[string, string, 'minor'|'moderate'|'major'|'critical', string, string]> = [
    ['MED-AAS-75', 'MED-WAR-5', 'critical',
      'Aspirin + Warfarin: significantly increased bleeding risk',
      'Avoid co-administration; if essential, monitor INR weekly and watch for bleeding.'],
    ['MED-CIP-500', 'MED-WAR-5', 'major',
      'Ciprofloxacin potentiates Warfarin via CYP1A2 inhibition',
      'Reduce Warfarin dose by 25–50%; monitor INR every 3–4 days.'],
    ['MED-IBU-400', 'MED-AAS-75', 'moderate',
      'NSAID + aspirin: GI bleeding risk; reduces aspirin cardioprotective effect',
      'Avoid chronic co-use; prefer paracetamol for analgesia.'],
  ];
  for (const [a, b, severity, effect, mgmt] of interactions) {
    const [lo, hi] = a < b ? [a, b] : [b, a];
    await pool.query(
      `INSERT INTO drug_interactions
         (medicine_a_code, medicine_b_code, severity, clinical_effect, management_advice)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (medicine_a_code, medicine_b_code) DO NOTHING`,
      [lo, hi, severity, effect, mgmt],
    );
  }
  logger.info({ count: interactions.length }, 'seeded drug interactions');

  // -- Medicine-allergen map ------------------------------------------------
  const allergens: Array<[string, string]> = [
    ['MED-AMX-500', 'penicillin'],
    ['MED-PEN-V',   'penicillin'],
    ['MED-AAS-75',  'aspirin'],
    ['MED-IBU-400', 'nsaid'],
  ];
  for (const [code, allergen] of allergens) {
    await pool.query(
      `INSERT INTO medicine_allergen_map (medicine_code, allergen_code)
       VALUES ($1,$2) ON CONFLICT DO NOTHING`,
      [code, allergen],
    );
  }
  logger.info({ count: allergens.length }, 'seeded allergen map');

  // -- Admin user (so the admin portal has someone to log in as) -----------
  const { rows: existing } = await pool.query(
    `SELECT id FROM auth_users WHERE user_type = 'admin' LIMIT 1`,
  );
  if (existing.length === 0) {
    await pool.query(
      `INSERT INTO auth_users (user_type, phone, phone_verified, status)
       VALUES ('admin', '+923000000000', TRUE, 'active')`,
    );
    logger.info('seeded default admin (phone +923000000000)');
  }
}

seed()
  .then(() => { logger.info('seed complete'); process.exit(0); })
  .catch((err) => { logger.error({ err }, 'seed failed'); process.exit(1); });
