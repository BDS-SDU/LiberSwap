use ark_bn254::{Fq, G1Affine, G1Projective};
use ark_ec::ProjectiveCurve;
use ark_ff::Field;
use ark_relations::r1cs::{
    ConstraintSynthesizer,
    ConstraintSystemRef,
    SynthesisError,
};
use ark_r1cs_std::{
    alloc::AllocVar,
    eq::EqGadget,
    fields::fp::FpVar,
    groups::curves::short_weierstrass::bn254::G1Var,
    R1CSVar,
};


#[derive(Clone)]
pub struct MulCircuit {
    pub y_one: Option<Fq>,
    pub y_two: Option<Fq>,

    pub pub_y_one: Option<G1Affine>,  // y_pub_one
    pub pub_y_two: Option<G1Affine>,  // y_pub_two
    pub pub_y: Option<G1Affine>,      // y_pub
}

impl ConstraintSynthesizer<Fq> for MulCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fq>) -> Result<(), SynthesisError> {
        // 1)  y_one, y_two
        let y_one_var = FpVar::<Fq>::new_witness(
            cs.clone(), 
            || self.y_one.ok_or(SynthesisError::AssignmentMissing)
        )?;

        let y_two_var = FpVar::<Fq>::new_witness(
            cs.clone(), 
            || self.y_two.ok_or(SynthesisError::AssignmentMissing)
        )?;

        // 2)  y_pub_one, y_pub_two, y_pub
        let y_pub_one_var = G1Var::new_input(
            cs.clone(), 
            || self.pub_y_one.ok_or(SynthesisError::AssignmentMissing)
        )?;
        let y_pub_two_var = G1Var::new_input(
            cs.clone(),
            || self.pub_y_two.ok_or(SynthesisError::AssignmentMissing)
        )?;
        let y_pub_var = G1Var::new_input(
            cs.clone(),
            || self.pub_y.ok_or(SynthesisError::AssignmentMissing)
        )?;

        // 3)  Generator G
        let g_projective = G1Projective::prime_subgroup_generator();
        let g_affine = g_projective.into_affine();
        let g_var = G1Var::new_constant(cs.clone(), g_affine)?;

        // 4) y_pub_one == y_one * G
        let computed_y_pub_one_var = g_var.scalar_mul_le(
            &y_one_var.to_bits_le()?
        )?;
        computed_y_pub_one_var.enforce_equal(&y_pub_one_var)?;

        // 5) y_pub_two == y_two * G
        let computed_y_pub_two_var = g_var.scalar_mul_le(
            &y_two_var.to_bits_le()?
        )?;
        computed_y_pub_two_var.enforce_equal(&y_pub_two_var)?;

        // 6) y_pub == (y_one * y_two) * G
        let y_mul_var = &y_one_var * &y_two_var; 
        let computed_y_pub_var = g_var.scalar_mul_le(
            &y_mul_var.to_bits_le()?
        )?;
        computed_y_pub_var.enforce_equal(&y_pub_var)?;

        Ok(())
    }
}
