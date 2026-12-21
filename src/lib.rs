//! These days, there are many possible ways to communicate Bitcoin payment instructions.
//! This crate attempts to unify them into a simple parser which can read text provided directly by
//! a payer or via a QR code scan/URI open and convert it into payment instructions.
//!
//! This crate doesn't actually help you *pay* these instructions, but provides a unified way to
//! parse them.
//!
//! Payment instructions come in two versions -
//!  * [`ConfigurableAmountPaymentInstructions`] represent instructions which can be paid with a
//!    configurable amount, but may require further resolution to convert them into a
//!    [`FixedAmountPaymentInstructions`] for payment.
//!  * [`FixedAmountPaymentInstructions`] represent instructions for which the recipient wants a
//!    specific quantity of funds and needs no further resolution
//!
//! In general, you should resolve a string (received either from a QR code scan, a system URI open
//! call, a "recipient" text box, or a pasted "recipient" instruction) through
//! [`PaymentInstructions::parse`].
//!
//! From there, if you receive a [`PaymentInstructions::FixedAmount`] you should check that you
//! support at least one of the [`FixedAmountPaymentInstructions::methods`] and request approval
//! from the wallet owner to complete the payment.
//!
//! If you receive a [`PaymentInstructions::ConfigurableAmount`] instead, you should similarly
//! check that that you support one of the [`ConfigurableAmountPaymentInstructions::methods`] using
//! [`PossiblyResolvedPaymentMethod::method_type`], then display an amount selection UI to the
//! wallet owner. Once they've selected an amount, you should proceed with
//! [`ConfigurableAmountPaymentInstructions::set_amount`] to fetch a finalized
//! [`FixedAmountPaymentInstructions`] before moving to confirmation and payment.

#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![deny(rustdoc::private_intra_doc_links)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;
extern crate core;

use alloc::borrow::ToOwned;
use alloc::str::FromStr;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use bitcoin::address::NetworkUnchecked;
use bitcoin::constants::ChainHash;
use bitcoin::{address, Address, Network};
use core::time::Duration;
use lightning::offers::offer::{self, Offer};
use lightning::offers::parse::Bolt12ParseError;
use lightning_invoice::{
	Bolt11Invoice, Bolt11InvoiceDescriptionRef, Currency, ParseOrSemanticError,
};

#[cfg(feature = "std")]
mod dnssec_utils;

#[cfg(feature = "std")]
pub mod dns_resolver;

#[cfg(feature = "http")]
pub mod http_resolver;

#[cfg(feature = "std")] // TODO: Drop once we upgrade to LDK 0.2
pub mod onion_message_resolver;

pub mod amount;

pub mod receive;

pub mod ark;

pub mod cashu;

pub mod hrn_resolution;

use amount::Amount;
use hrn_resolution::{HrnResolution, HrnResolver, HumanReadableName};

/// A method which can be used to make a payment
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentMethod {
	/// A payment using lightning as described by the given BOLT 11 invoice.
	LightningBolt11(Bolt11Invoice),
	/// A payment using lightning as described by the given BOLT 12 offer.
	LightningBolt12(Offer),
	/// A payment directly on-chain to the specified address.
	OnChain(Address),
	/// A payment using Bark as described by the given Bark address.
	Bark(ark::BarkAddress),
	/// A payment using Cashu as described by the given NUT-26 payment request.
	Cashu(cashu::CashuPaymentRequest),
}

impl PaymentMethod {
	fn amount(&self) -> Option<Amount> {
		match self {
			PaymentMethod::LightningBolt11(invoice) => {
				invoice.amount_milli_satoshis().map(|amt_msat| {
					let res = Amount::from_milli_sats(amt_msat);
					debug_assert!(res.is_ok(), "This should be rejected at parse-time");
					res.unwrap_or(Amount::ZERO)
				})
			},
			PaymentMethod::LightningBolt12(offer) => match offer.amount() {
				Some(offer::Amount::Bitcoin { amount_msats }) => {
					let res = Amount::from_milli_sats(amount_msats);
					debug_assert!(res.is_ok(), "This should be rejected at parse-time");
					Some(res.unwrap_or(Amount::ZERO))
				},
				Some(offer::Amount::Currency { .. }) => None,
				None => None,
			},
			PaymentMethod::OnChain(_) | PaymentMethod::Bark(_) => None,
			PaymentMethod::Cashu(req) => match req.unit {
				Some(cashu::CurrencyUnit::Sat) => {
					req.amount.and_then(|a| Amount::from_sats(a).ok())
				},
				Some(cashu::CurrencyUnit::Msat) => {
					req.amount.and_then(|a| Amount::from_milli_sats(a).ok())
				},
				_ => None,
			},
		}
	}

	fn is_lightning(&self) -> bool {
		match self {
			PaymentMethod::LightningBolt11(_) => true,
			PaymentMethod::LightningBolt12(_) => true,
			PaymentMethod::OnChain(_) => false,
			PaymentMethod::Bark(_) => false,
			PaymentMethod::Cashu(_) => false,
		}
	}

	fn is_ark(&self) -> bool {
		match self {
			PaymentMethod::Bark(_) => true,
			PaymentMethod::LightningBolt11(_)
			| PaymentMethod::LightningBolt12(_)
			| PaymentMethod::OnChain(_)
			| PaymentMethod::Cashu(_) => false,
		}
	}

	fn has_fixed_amount(&self) -> bool {
		match self {
			PaymentMethod::LightningBolt11(invoice) => invoice.amount_milli_satoshis().is_some(),
			PaymentMethod::LightningBolt12(offer) => match offer.amount() {
				Some(offer::Amount::Bitcoin { .. }) => true,
				Some(offer::Amount::Currency { .. }) => true,
				None => false,
			},
			PaymentMethod::OnChain(_) => false,
			PaymentMethod::Bark(_) => false,
			PaymentMethod::Cashu(req) => req.amount.is_some(),
		}
	}
}

/// A payment method which may require further resolution once the amount we wish to pay is fixed.
pub enum PossiblyResolvedPaymentMethod<'a> {
	/// A payment using lightning as described by a BOLT 11 invoice which will be provided by this
	/// LNURL-pay endpoint
	LNURLPay {
		/// The minimum value the recipient will accept payment for.
		min_value: Amount,
		/// The maximum value the recipient will accept payment for.
		max_value: Amount,
		/// The URI which must be fetched (once an `amount` parameter is added) to fully resolve
		/// this into a [`Bolt11Invoice`].
		callback: &'a str,
	},
	/// A payment method which has been fully resolved.
	Resolved(&'a PaymentMethod),
}

/// The method that a [`PossiblyResolvedPaymentMethod`] will eventually resolve to.
///
/// This is useful to determine if you support the required payment mechanism for a
/// [`ConfigurableAmountPaymentInstructions`] before you display an amount selector to the wallet
/// owner.
pub enum PaymentMethodType {
	/// The [`PossiblyResolvedPaymentMethod`] will eventually resolve to a
	/// [`PaymentMethod::LightningBolt11`].
	LightningBolt11,
	/// The [`PossiblyResolvedPaymentMethod`] will eventually resolve to a
	/// [`PaymentMethod::LightningBolt12`].
	LightningBolt12,
	/// The [`PossiblyResolvedPaymentMethod`] will eventually resolve to a
	/// [`PaymentMethod::OnChain`].
	OnChain,
	/// The [`PossiblyResolvedPaymentMethod`] will eventually resolve to a [`PaymentMethod::Bark`].
	Bark,
	/// The [`PossiblyResolvedPaymentMethod`] will eventually resolve to a
	/// [`PaymentMethod::Cashu`].
	Cashu,
}

impl<'a> PossiblyResolvedPaymentMethod<'a> {
	/// Fetches the [`PaymentMethodType`] that this payment method will ultimately resolve to.
	pub fn method_type(&self) -> PaymentMethodType {
		match self {
			Self::LNURLPay { .. } => PaymentMethodType::LightningBolt11,
			Self::Resolved(PaymentMethod::LightningBolt11(_)) => PaymentMethodType::LightningBolt11,
			Self::Resolved(PaymentMethod::LightningBolt12(_)) => PaymentMethodType::LightningBolt12,
			Self::Resolved(PaymentMethod::OnChain(_)) => PaymentMethodType::OnChain,
			Self::Resolved(PaymentMethod::Bark(_)) => PaymentMethodType::Bark,
			Self::Resolved(PaymentMethod::Cashu(_)) => PaymentMethodType::Cashu,
		}
	}
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct PaymentInstructionsImpl {
	description: Option<String>,
	methods: Vec<PaymentMethod>,
	ln_amt: Option<Amount>,
	cashu_amt: Option<Amount>,
	onchain_amt: Option<Amount>,
	ark_amt: Option<Amount>,
	lnurl: Option<(String, [u8; 32], Amount, Amount)>,
	pop_callback: Option<String>,
	hrn: Option<HumanReadableName>,
	hrn_proof: Option<Vec<u8>>,
}

/// Defines common accessors for payment instructions in relation to [`PaymentInstructionsImpl`]
macro_rules! common_methods {
	($struct: ty) => {
		impl $struct {
			/// A recipient-provided description of the payment instructions.
			///
			/// This may be:
			///  * the `label` or `message` parameter in a BIP 321 bitcoin: URI
			///  * the `description` field in a lightning BOLT 11 invoice
			///  * the `description` field in a lightning BOLT 12 offer
			#[inline]
			pub fn recipient_description(&self) -> Option<&str> {
				self.inner().description.as_ref().map(|d| d.as_str())
			}

			/// Fetches the proof-of-payment callback URI.
			///
			/// Once a payment has been completed, the proof-of-payment (hex-encoded payment preimage for a
			/// lightning BOLT 11 invoice, raw transaction serialized in hex for on-chain payments,
			/// not-yet-defined for lightning BOLT 12 invoices and Bark payments) must be appended to this
			/// URI and the URI opened with the default system URI handler.
			#[inline]
			pub fn pop_callback(&self) -> Option<&str> {
				self.inner().pop_callback.as_ref().map(|c| c.as_str())
			}

			/// Fetches the [`HumanReadableName`] which was resolved, if the resolved payment instructions
			/// were for a Human Readable Name.
			#[inline]
			pub fn human_readable_name(&self) -> &Option<HumanReadableName> {
				&self.inner().hrn
			}

			/// Fetches the BIP 353 DNSSEC proof which was used to resolve these payment instructions, if
			/// they were resolved from a HumanReadable Name using BIP 353.
			///
			/// This proof should be included in any PSBT output (as type `PSBT_OUT_DNSSEC_PROOF`)
			/// generated using these payment instructions.
			///
			/// It should also be stored to allow us to later prove that this payment was made to
			/// [`Self::human_readable_name`].
			#[inline]
			pub fn bip_353_dnssec_proof(&self) -> &Option<Vec<u8>> {
				&self.inner().hrn_proof
			}
		}
	};
}

/// Parsed payment instructions representing a set of possible ways to pay a fixed quantity to a
/// recipient, as well as some associated metadata.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FixedAmountPaymentInstructions {
	inner: PaymentInstructionsImpl,
}

impl FixedAmountPaymentInstructions {
	/// The maximum amount any payment instruction requires payment for.
	///
	/// If `None`, the only available payment method requires payment in a currency other than
	/// sats, requiring currency conversion to determine the amount required.
	///
	/// Note that we may allow different [`Self::methods`] to have slightly different amounts (e.g.
	/// if a recipient wishes to be paid more for on-chain payments to offset their future fees),
	/// but only up to [`MAX_AMOUNT_DIFFERENCE`].
	pub fn max_amount(&self) -> Option<Amount> {
		[self.inner.ln_amt, self.inner.onchain_amt, self.inner.ark_amt, self.inner.cashu_amt]
			.into_iter()
			.flatten()
			.max()
	}

	/// The amount which the payment instruction requires payment for when paid over lightning.
	///
	/// We require that all lightning payment methods in payment instructions require an identical
	/// amount for payment, and thus if this method returns `None` it indicates either:
	///  * no lightning payment instructions exist,
	///  * the only lightning payment instructions are for a BOLT 12 offer denominated in a
	///    non-Bitcoin currency.
	///
	/// Note that if this object was built by resolving a [`ConfigurableAmountPaymentInstructions`]
	/// with [`set_amount`] on a lightning BOLT 11 or BOLT 12 invoice-containing instruction, this
	/// will return `Some` but the [`Self::methods`] with [`PaymentMethod::LightningBolt11`] or
	/// [`PaymentMethod::LightningBolt12`] may still contain instructions without amounts.
	///
	/// [`set_amount`]: ConfigurableAmountPaymentInstructions::set_amount
	pub fn ln_payment_amount(&self) -> Option<Amount> {
		self.inner.ln_amt
	}

	/// The amount which the payment instruction requires payment for when paid via Cashu.
	///
	/// We require that all Cashu payment methods in payment instructions require an identical
	/// amount for payment.
	pub fn cashu_payment_amount(&self) -> Option<Amount> {
		self.inner.cashu_amt
	}

	/// The amount which the payment instruction requires payment for when paid on-chain.
	///
	/// Will return `None` if no on-chain payment instructions are available.
	///
	/// There is no way to encode different payment amounts for multiple on-chain formats
	/// currently, and as such all on-chain [`PaymentMethod`]s are for the same amount.
	pub fn onchain_payment_amount(&self) -> Option<Amount> {
		self.inner.onchain_amt
	}

	/// The amount which the payment instruction requires when paid via Ark.
	///
	/// Will return `None` if no Ark payment instructions are available.
	///
	/// We require that all Ark payment methods in payment instructions require an identical amount
	/// for payment.
	pub fn ark_payment_amount(&self) -> Option<Amount> {
		self.inner.ark_amt
	}

	/// The list of [`PaymentMethod`]s.
	#[inline]
	pub fn methods(&self) -> &[PaymentMethod] {
		&self.inner.methods
	}

	fn inner(&self) -> &PaymentInstructionsImpl {
		&self.inner
	}
}

common_methods!(FixedAmountPaymentInstructions);

/// Parsed payment instructions representing a set of possible ways to pay a configurable quantity
/// of Bitcoin, as well as some associated metadata.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfigurableAmountPaymentInstructions {
	inner: PaymentInstructionsImpl,
}

impl ConfigurableAmountPaymentInstructions {
	/// The minimum amount which the recipient will accept payment for, if provided as a part of
	/// the payment instructions.
	pub fn min_amt(&self) -> Option<Amount> {
		self.inner.lnurl.as_ref().map(|(_, _, a, _)| *a)
	}

	/// The minimum amount which the recipient will accept payment for, if provided as a part of
	/// the payment instructions.
	pub fn max_amt(&self) -> Option<Amount> {
		self.inner.lnurl.as_ref().map(|(_, _, _, a)| *a)
	}

	/// The supported list of [`PossiblyResolvedPaymentMethod`].
	///
	/// See [`PossiblyResolvedPaymentMethod::method_type`] for the specific payment protocol which
	/// each payment method will ultimately resolve to.
	#[inline]
	pub fn methods<'a>(&'a self) -> impl Iterator<Item = PossiblyResolvedPaymentMethod<'a>> {
		let res = self.inner().methods.iter().map(PossiblyResolvedPaymentMethod::Resolved);
		res.chain(self.inner().lnurl.iter().map(|(callback, _, min, max)| {
			PossiblyResolvedPaymentMethod::LNURLPay { callback, min_value: *min, max_value: *max }
		}))
	}

	/// Resolve the configurable amount to a fixed amount and create a
	/// [`FixedAmountPaymentInstructions`].
	///
	/// May resolve LNURL-Pay instructions that were created from an LN-Address Human Readable
	/// Name into a lightning [`Bolt11Invoice`].
	///
	/// Note that for lightning BOLT 11 or BOLT 12 instructions, we cannot modify the invoice/offer
	/// itself and thus cannot set a specific amount on the [`PaymentMethod::LightningBolt11`] or
	/// [`PaymentMethod::LightningBolt12`] inner fields themselves. Still,
	/// [`FixedAmountPaymentInstructions::ln_payment_amount`] will return the value provided in
	/// `amount`.
	pub async fn set_amount<R: HrnResolver>(
		self, amount: Amount, resolver: &R,
	) -> Result<FixedAmountPaymentInstructions, &'static str> {
		let mut inner = self.inner;
		if let Some((callback, expected_desc_hash, min, max)) = inner.lnurl.take() {
			if amount < min || amount > max {
				return Err("Amount was not within the min_amt/max_amt bounds");
			}
			debug_assert!(inner.methods.is_empty());
			debug_assert!(inner.onchain_amt.is_none());
			debug_assert!(inner.ark_amt.is_none());
			debug_assert!(inner.cashu_amt.is_none());
			debug_assert!(inner.pop_callback.is_none());
			debug_assert!(inner.hrn_proof.is_none());
			let bolt11 =
				resolver.resolve_lnurl_to_invoice(callback, amount, expected_desc_hash).await?;
			if bolt11.amount_milli_satoshis() != Some(amount.milli_sats()) {
				return Err("LNURL resolution resulted in a BOLT 11 invoice with the wrong amount");
			}
			inner.methods = vec![PaymentMethod::LightningBolt11(bolt11)];
			inner.ln_amt = Some(amount);
		} else {
			if inner.methods.iter().any(|meth| matches!(meth, PaymentMethod::OnChain(_))) {
				let amt = Amount::from_sats((amount.milli_sats() + 999) / 1000)
					.map_err(|_| "Requested amount was too close to 21M sats to round up")?;
				inner.onchain_amt = Some(amt);
			}
			if inner.methods.iter().any(|meth| meth.is_ark()) {
				let amt = Amount::from_sats((amount.milli_sats() + 999) / 1000)
					.map_err(|_| "Requested amount was too close to 21M sats to round up")?;
				inner.ark_amt = Some(amt);
			}
			if inner.methods.iter().any(|meth| meth.is_lightning()) {
				inner.ln_amt = Some(amount);
			}
			if inner.methods.iter().any(|meth| matches!(meth, PaymentMethod::Cashu(_))) {
				inner.cashu_amt = Some(amount);
			}
		}
		Ok(FixedAmountPaymentInstructions { inner })
	}

	fn inner(&self) -> &PaymentInstructionsImpl {
		&self.inner
	}
}

common_methods!(ConfigurableAmountPaymentInstructions);

/// Parsed payment instructions representing a set of possible ways to pay, as well as some
/// associated metadata.
///
/// Currently we can resolve the following strings into payment instructions:
///  * BIP 321 bitcoin: URIs
///  * Lightning BOLT 11 invoices (optionally with the lightning: URI prefix)
///  * Lightning BOLT 12 offers
///  * On-chain addresses
///  * Bark addresses
///  * BIP 353 human-readable names in the name@domain format.
///  * LN-Address human-readable names in the name@domain format.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PaymentInstructions {
	/// The payment instructions support a variable amount which must be selected prior to payment.
	///
	/// In general, you should first check that you support some of the payment methods by calling
	/// [`PossiblyResolvedPaymentMethod::method_type`] on each method in
	/// [`ConfigurableAmountPaymentInstructions::methods`], then request the intended amount from
	/// the wallet owner and build the final instructions using
	/// [`ConfigurableAmountPaymentInstructions::set_amount`].
	ConfigurableAmount(ConfigurableAmountPaymentInstructions),
	/// The payment instructions support only payment for specific amount(s) given by
	/// [`FixedAmountPaymentInstructions::ln_payment_amount`] and
	/// [`FixedAmountPaymentInstructions::onchain_payment_amount`],
	/// [`FixedAmountPaymentInstructions::ark_payment_amount`], and
	/// [`FixedAmountPaymentInstructions::cashu_payment_amount`] (which are within
	/// [`MAX_AMOUNT_DIFFERENCE`] of each other).
	FixedAmount(FixedAmountPaymentInstructions),
}

common_methods!(PaymentInstructions);

impl PaymentInstructions {
	fn inner(&self) -> &PaymentInstructionsImpl {
		match self {
			PaymentInstructions::ConfigurableAmount(inner) => &inner.inner,
			PaymentInstructions::FixedAmount(inner) => &inner.inner,
		}
	}
}

/// The maximum amount requested that we will allow individual payment methods to differ in
/// satoshis.
///
/// If any [`PaymentMethod`] is for an amount different by more than this amount from another
/// [`PaymentMethod`], we will consider it a [`ParseError::InconsistentInstructions`].
pub const MAX_AMOUNT_DIFFERENCE: Amount = Amount::from_sats_panicy(100);

/// An error when parsing payment instructions into [`PaymentInstructions`].
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub enum ParseError {
	/// An invalid lightning BOLT 11 invoice was encountered
	InvalidBolt11(ParseOrSemanticError),
	/// An invalid lightning BOLT 12 offer was encountered
	InvalidBolt12(Bolt12ParseError),
	/// An invalid on-chain address was encountered
	InvalidOnChain(address::ParseError),
	/// An invalid Bark address was encountered
	InvalidArk(ark::ParseAddressError),
	/// An invalid Cashu payment request was encountered
	InvalidCashu(cashu::Error),
	/// An invalid lnurl was encountered
	InvalidLnurl(&'static str),
	/// The payment instructions encoded instructions for a network other than the one specified,
	/// as the contained [`OtherNetwork`] describes.
	WrongNetwork(OtherNetwork),
	/// Different parts of the payment instructions were inconsistent.
	///
	/// A developer-readable error string is provided, though you may or may not wish to provide
	/// this directly to users.
	InconsistentInstructions(&'static str),
	/// The instructions were invalid due to a semantic error.
	///
	/// A developer-readable error string is provided, though you may or may not wish to provide
	/// this directly to users.
	InvalidInstructions(&'static str),
	/// The payment instructions did not appear to match any known form of payment instructions.
	UnknownPaymentInstructions,
	/// The BIP 321 bitcoin: URI included unknown required parameter(s)
	UnknownRequiredParameter,
	/// The call to [`HrnResolver::resolve_hrn`] failed with the contained error.
	HrnResolutionError(&'static str),
	/// The payment instructions have expired and are no longer payable.
	InstructionsExpired,
}

/// An instruction for a network other than the one the payment instructions were parsed for, and
/// the network(s) it is for.
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub enum OtherNetwork {
	/// A BOLT 11 invoice, of the given currency. Its [`Bolt11Invoice::network`] cannot stand in:
	/// it reads a simnet invoice as regtest.
	Bolt11(Currency),
	/// A BOLT 12 offer, for the given chains.
	Bolt12(Vec<ChainHash>),
	/// An on-chain address; one encoding can be valid on several networks.
	OnChain(Address<NetworkUnchecked>),
	/// A Bark address, for the test networks if `testnet` (`tark`), otherwise for mainnet (`ark`).
	Bark {
		/// Whether the address uses Bark's test-network HRP.
		testnet: bool,
	},
}

fn check_expiry(_expiry: Duration) -> Result<(), ParseError> {
	#[cfg(feature = "std")]
	{
		use std::time::SystemTime;
		if let Ok(now) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
			if now > _expiry {
				return Err(ParseError::InstructionsExpired);
			}
		}
	}
	Ok(())
}

struct Bolt11Amounts {
	ln_amount: Option<Amount>,
	fallbacks_amount: Option<Amount>,
}

fn instructions_from_bolt11(
	invoice: Bolt11Invoice, network: Network,
) -> Result<(Option<String>, Bolt11Amounts, impl Iterator<Item = PaymentMethod>), ParseError> {
	if invoice.currency() != Currency::from(network) {
		return Err(ParseError::WrongNetwork(OtherNetwork::Bolt11(invoice.currency())));
	}
	if let Some(expiry) = invoice.expires_at() {
		check_expiry(expiry)?;
	}

	let fallbacks = invoice.fallback_addresses().into_iter().map(PaymentMethod::OnChain);

	let mut fallbacks_amount = None;
	let mut ln_amount = None;
	if let Some(amt_msat) = invoice.amount_milli_satoshis() {
		let err = "BOLT 11 invoice required an amount greater than 21M BTC";
		ln_amount = Some(
			Amount::from_milli_sats(amt_msat).map_err(|_| ParseError::InvalidInstructions(err))?,
		);
		if !invoice.fallbacks().is_empty() {
			fallbacks_amount = Some(
				Amount::from_sats((amt_msat + 999) / 1000)
					.map_err(|_| ParseError::InvalidInstructions(err))?,
			);
		}
	}

	let amounts = Bolt11Amounts { ln_amount, fallbacks_amount };

	if let Bolt11InvoiceDescriptionRef::Direct(desc) = invoice.description() {
		Ok((
			Some(desc.as_inner().0.clone()),
			amounts,
			Some(PaymentMethod::LightningBolt11(invoice)).into_iter().chain(fallbacks),
		))
	} else {
		Ok((
			None,
			amounts,
			Some(PaymentMethod::LightningBolt11(invoice)).into_iter().chain(fallbacks),
		))
	}
}

fn check_offer(offer: Offer, net: Network) -> Result<(Option<String>, PaymentMethod), ParseError> {
	if !offer.supports_chain(net.chain_hash()) {
		return Err(ParseError::WrongNetwork(OtherNetwork::Bolt12(offer.chains())));
	}
	if let Some(expiry) = offer.absolute_expiry() {
		check_expiry(expiry)?;
	}
	let description = offer.description().map(|desc| desc.0.to_owned());
	if let Some(offer::Amount::Bitcoin { amount_msats }) = offer.amount() {
		if Amount::from_milli_sats(amount_msats).is_err() {
			let err = "BOLT 12 offer requested an amount greater than 21M BTC";
			return Err(ParseError::InvalidInstructions(err));
		}
	}
	Ok((description, PaymentMethod::LightningBolt12(offer)))
}

fn require_onchain_network(
	addr: Address<NetworkUnchecked>, network: Network,
) -> Result<Address, ParseError> {
	if addr.is_valid_for_network(network) {
		Ok(addr.assume_checked())
	} else {
		Err(ParseError::WrongNetwork(OtherNetwork::OnChain(addr)))
	}
}

fn require_bark_network(
	addr: ark::BarkAddress, network: Network,
) -> Result<ark::BarkAddress, ParseError> {
	let testnet = addr.is_testnet();
	addr.require_network(network)
		.map_err(|_| ParseError::WrongNetwork(OtherNetwork::Bark { testnet }))
}

// What str.split_once() should do...
fn split_once(haystack: &str, needle: char) -> (&str, Option<&str>) {
	haystack.split_once(needle).map(|(a, b)| (a, Some(b))).unwrap_or((haystack, None))
}

/// LUD-01 only allows LNURL endpoints which are fetched over `https` or over `http` if the host is
/// a Tor onion service, as anything else would allow a network attacker to trivially rewrite the
/// payment instructions we end up with.
///
/// We additionally allow `http` to loopback hosts, which cannot be intercepted by a network
/// attacker and are useful when testing against a local server.
fn check_lnurl_url(url: &str) -> Result<(), ParseError> {
	let err = "LNURL must be fetched over https, or over http for onion or loopback hosts";
	let (scheme, rest) = split_once(url, ':');
	let authority = match rest.and_then(|rest| rest.strip_prefix("//")) {
		Some(authority) => authority,
		None => return Err(ParseError::InvalidLnurl(err)),
	};
	if scheme.eq_ignore_ascii_case("https") {
		return Ok(());
	}
	if !scheme.eq_ignore_ascii_case("http") {
		return Err(ParseError::InvalidLnurl(err));
	}

	let authority_end = authority.find(['/', '?', '#']);
	let authority = &authority[..authority_end.unwrap_or(authority.len())];
	let host_port = match authority.rfind('@') {
		Some(idx) => &authority[idx + 1..],
		None => authority,
	};
	// An IPv6 host is wrapped in brackets, which we have to walk past before looking for the port
	let host = match host_port.find(']') {
		Some(idx) => &host_port[..idx + 1],
		None => split_once(host_port, ':').0,
	};

	let onion = host.len() > ".onion".len() && host.to_ascii_lowercase().ends_with(".onion");
	let loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
	if onion || loopback {
		Ok(())
	} else {
		Err(ParseError::InvalidLnurl(err))
	}
}

fn un_percent_encode(encoded: &str) -> Result<String, ParseError> {
	let mut res = Vec::with_capacity(encoded.len());
	let mut iter = encoded.bytes();
	let err = "A Proof of Payment URI was not properly %-encoded in a BIP 321 bitcoin: URI";
	while let Some(b) = iter.next() {
		if b == b'%' {
			// RFC 3986 section 2.1: a percent-encoded octet is two hex digits, in either case.
			let mut hex_digit = || iter.next().and_then(|digit| char::from(digit).to_digit(16));
			let high = hex_digit().ok_or(ParseError::InvalidInstructions(err))?;
			let low = hex_digit().ok_or(ParseError::InvalidInstructions(err))?;
			res.push(((high << 4) | low) as u8);
		} else {
			res.push(b);
		}
	}
	String::from_utf8(res).map_err(|_| ParseError::InvalidInstructions(err))
}

#[test]
fn test_un_percent_encode() {
	assert_eq!(un_percent_encode("%20").unwrap(), " ");
	assert_eq!(un_percent_encode("42%20 ").unwrap(), "42  ");
	assert!(un_percent_encode("42%2").is_err());
	assert_eq!(un_percent_encode("42%2a").unwrap(), "42*");
	assert_eq!(un_percent_encode("initiatingapp%3a").unwrap(), "initiatingapp:");
	assert_eq!(un_percent_encode("initiatingapp%3A").unwrap(), "initiatingapp:");
	assert!(un_percent_encode("42%2g").is_err());
	assert!(un_percent_encode("42%g2").is_err());
}

/// `instructions` without its fragment if it is a `bitcoin:` URI: BIP 321 URIs follow RFC 3986,
/// whose query ends at the first `#` (section 3.4).
fn without_bitcoin_fragment(instructions: &str) -> &str {
	let bitcoin_uri = instructions.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("bitcoin:"));
	if bitcoin_uri {
		split_once(instructions, '#').0
	} else {
		instructions
	}
}

/// A BIP 321 query parameter's key as it is compared: RFC 3986 section 2.3 makes a
/// percent-escaped unreserved character equivalent to the character, so it is decoded, while any
/// other escape is kept as written.
fn param_key(key: &str) -> Result<String, ParseError> {
	let unescaped = "A query parameter key in a BIP 321 bitcoin: URI was not properly %-encoded";
	let invalid =
		"A query parameter key in a BIP 321 bitcoin: URI held a character a URI query cannot";
	let unreserved = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~');
	// BIP 321's qchar: what RFC 3986 section 3.4 allows in a query, but the `&` and `=` it
	// separates parameters with. A `%` begins an escape, which the loop checks for first.
	let qchar = |c: char| unreserved(c) || "!$'()*+,;:@/?".contains(c);
	let mut res = String::with_capacity(key.len());
	let mut chars = key.chars();
	while let Some(c) = chars.next() {
		if c == '%' {
			let mut hex_digit =
				|| chars.next().and_then(|digit| Some((digit, digit.to_digit(16)?)));
			let ((high, high_value), (low, low_value)) = match (hex_digit(), hex_digit()) {
				(Some(high), Some(low)) => (high, low),
				_ => return Err(ParseError::InvalidInstructions(unescaped)),
			};
			let decoded = char::from(((high_value << 4) | low_value) as u8);
			if unreserved(decoded) {
				res.push(decoded);
			} else {
				res.push(c);
				res.push(high);
				res.push(low);
			}
		} else if qchar(c) {
			res.push(c);
		} else {
			return Err(ParseError::InvalidInstructions(invalid));
		}
	}
	Ok(res)
}

fn parse_resolved_instructions(
	instructions: &str, network: Network, supports_proof_of_payment_callbacks: bool,
	hrn: Option<HumanReadableName>, hrn_proof: Option<Vec<u8>>,
) -> Result<PaymentInstructions, ParseError> {
	let instructions = without_bitcoin_fragment(instructions);
	let (uri_proto, uri_suffix) = split_once(instructions, ':');

	if uri_proto.eq_ignore_ascii_case("bitcoin") {
		let (body, params) = split_once(uri_suffix.unwrap_or(""), '?');
		let mut methods = Vec::new();
		let mut description = None;
		let mut pop_callback = None;
		let mut pop_seen = false;
		if !body.is_empty() {
			let addr = Address::from_str(body).map_err(ParseError::InvalidOnChain)?;
			let address = require_onchain_network(addr, network)?;
			methods.push(PaymentMethod::OnChain(address));
		}
		if let Some(params) = params {
			let mut onchain_amt = None;
			let mut ark_amt = None;
			for param in params.split('&') {
				let (k, v) = split_once(param, '=');
				let key = param_key(k)?;
				let k = key.as_str();

				let mut parse_segwit = |pfx| {
					if let Some(address_string) = v {
						if address_string.is_char_boundary(3)
							&& !address_string[..3].eq_ignore_ascii_case(pfx)
						{
							// `bc`/`tb` key-values must only include bech32/bech32m strings with
							// HRP "bc"/"tb" (i.e. mainnet/testnet Segwit addresses).
							let err = "BIP 321 bitcoin: URI contained a bc/tb instruction which was not a Segwit address (bc1*/tb1*)";
							return Err(ParseError::InvalidInstructions(err));
						}
						let addr = Address::from_str(address_string)
							.map_err(ParseError::InvalidOnChain)?;
						let address = require_onchain_network(addr, network)?;
						methods.push(PaymentMethod::OnChain(address));
					} else {
						let err = "BIP 321 bitcoin: URI contained a bc (Segwit address) instruction without a value";
						return Err(ParseError::InvalidInstructions(err));
					}
					Ok(())
				};
				if k.eq_ignore_ascii_case("bc") || k.eq_ignore_ascii_case("req-bc") {
					parse_segwit("bc1")?;
				} else if k.eq_ignore_ascii_case("tb") || k.eq_ignore_ascii_case("req-tb") {
					parse_segwit("tb1")?;
				} else if k.eq_ignore_ascii_case("ark")
					|| k.eq_ignore_ascii_case("req-ark")
					|| k.eq_ignore_ascii_case("tark")
					|| k.eq_ignore_ascii_case("req-tark")
				{
					if let Some(address_string) = v {
						let expected_hrp =
							if k.eq_ignore_ascii_case("ark") || k.eq_ignore_ascii_case("req-ark") {
								"ark1"
							} else {
								"tark1"
							};
						if address_string.is_char_boundary(expected_hrp.len())
							&& !address_string[..expected_hrp.len()]
								.eq_ignore_ascii_case(expected_hrp)
						{
							let err = "BIP 321 bitcoin: URI contained an ark/tark instruction which did not match its Bark address HRP";
							return Err(ParseError::InvalidInstructions(err));
						}
						let addr = ark::BarkAddress::from_str(address_string)
							.map_err(ParseError::InvalidArk)?;
						let address = require_bark_network(addr, network)?;
						methods.push(PaymentMethod::Bark(address));
					} else {
						let err =
							"BIP 321 bitcoin: URI contained an ark/tark instruction without a value";
						return Err(ParseError::InvalidInstructions(err));
					}
				} else if k.eq_ignore_ascii_case("lightning")
					|| k.eq_ignore_ascii_case("req-lightning")
				{
					if let Some(invoice_string) = v {
						let invoice = Bolt11Invoice::from_str(invoice_string)
							.map_err(ParseError::InvalidBolt11)?;
						let (desc, amounts, method_iter) =
							instructions_from_bolt11(invoice, network)?;
						if let Some(fallbacks_amt) = amounts.fallbacks_amount {
							if onchain_amt.is_some() && onchain_amt != Some(fallbacks_amt) {
								let err = "BIP 321 bitcoin: URI contains lightning (BOLT 11 invoice) instructions with varying values";
								return Err(ParseError::InconsistentInstructions(err));
							}
							onchain_amt = Some(fallbacks_amt);
						}
						if let Some(desc) = desc {
							description = Some(desc);
						}
						for method in method_iter {
							methods.push(method);
						}
					} else {
						let err = "BIP 321 bitcoin: URI contained a lightning (BOLT 11 invoice) instruction without a value";
						return Err(ParseError::InvalidInstructions(err));
					}
				} else if k.eq_ignore_ascii_case("creq") || k.eq_ignore_ascii_case("req-creq") {
					if let Some(creq_string) = v {
						let creq = cashu::CashuPaymentRequest::from_str(creq_string)
							.map_err(ParseError::InvalidCashu)?;
						if let Some(desc) = &creq.description {
							description = Some(desc.clone());
						}
						methods.push(PaymentMethod::Cashu(creq));
					} else {
						let err = "BIP 321 bitcoin: URI contained a creq (Cashu) instruction without a value";
						return Err(ParseError::InvalidInstructions(err));
					}
				} else if k.eq_ignore_ascii_case("lno") || k.eq_ignore_ascii_case("req-lno") {
					if let Some(offer_string) = v {
						let offer =
							Offer::from_str(offer_string).map_err(ParseError::InvalidBolt12)?;
						let (desc, method) = check_offer(offer, network)?;
						if let Some(desc) = desc {
							description = Some(desc);
						}
						methods.push(method);
					} else {
						let err = "BIP 321 bitcoin: URI contained a lightning (BOLT 11 invoice) instruction without a value";
						return Err(ParseError::InvalidInstructions(err));
					}
				} else if k.eq_ignore_ascii_case("amount") || k.eq_ignore_ascii_case("req-amount") {
					// We handle this in the second loop below
				} else if k.eq_ignore_ascii_case("label") || k.eq_ignore_ascii_case("message") {
					// We handle this in the second loop below. Neither value is kept, so a
					// `req-label` or `req-message` is a `req-` key we do not handle, below.
				} else if k.eq_ignore_ascii_case("pop") || k.eq_ignore_ascii_case("req-pop") {
					let required = k.eq_ignore_ascii_case("req-pop");
					if required && !supports_proof_of_payment_callbacks {
						return Err(ParseError::UnknownRequiredParameter);
					}
					if pop_seen {
						let err = "Multiple proof of payment callbacks appeared in a BIP 321 bitcoin: URI";
						return Err(ParseError::InvalidInstructions(err));
					}
					pop_seen = true;
					if let Some(v) = v {
						let callback_uri = un_percent_encode(v)?;
						let (proto, _) = split_once(&callback_uri, ':');
						let proto_isnt_local_app = proto.eq_ignore_ascii_case("javascript")
							|| proto.eq_ignore_ascii_case("http")
							|| proto.eq_ignore_ascii_case("https")
							|| proto.eq_ignore_ascii_case("file")
							|| proto.eq_ignore_ascii_case("mailto")
							|| proto.eq_ignore_ascii_case("ftp")
							|| proto.eq_ignore_ascii_case("wss")
							|| proto.eq_ignore_ascii_case("ws")
							|| proto.eq_ignore_ascii_case("ssh")
							|| proto.eq_ignore_ascii_case("tel") // lol
							|| proto.eq_ignore_ascii_case("data")
							|| proto.eq_ignore_ascii_case("blob");
						if !proto_isnt_local_app {
							pop_callback = Some(callback_uri);
						} else if required {
							let err = "Proof of payment callback would not have opened a local app";
							return Err(ParseError::InvalidInstructions(err));
						}
						// BIP 321: for such an optional `pop`, "the wallet should make a payment as it
						// normally would but MUST NOT interact with" the URI, so it is dropped.
					} else {
						let err = "Missing value for a Proof of Payment instruction in a BIP 321 bitcoin: URI";
						return Err(ParseError::InvalidInstructions(err));
					}
				} else if k.is_char_boundary(4) && k[..4].eq_ignore_ascii_case("req-") {
					return Err(ParseError::UnknownRequiredParameter);
				}
			}
			let mut label = None;
			let mut message = None;
			let mut had_amt_param = false;
			let mut uri_amt = None;
			for param in params.split('&') {
				let (k, v) = split_once(param, '=');
				let key = param_key(k)?;
				let k = key.as_str();
				if k.eq_ignore_ascii_case("amount") || k.eq_ignore_ascii_case("req-amount") {
					if let Some(v) = v {
						if had_amt_param {
							let err = "Multiple amount parameters in a BIP 321 bitcoin: URI ";
							return Err(ParseError::InvalidInstructions(err));
						}
						had_amt_param = true;

						let err = "The amount parameter in a BIP 321 bitcoin: URI was invalid";
						let btc_amt =
							bitcoin::Amount::from_str_in(v, bitcoin::Denomination::Bitcoin)
								.map_err(|_| ParseError::InvalidInstructions(err))?;

						let err = "The amount parameter in a BIP 321 bitcoin: URI was greater than 21M BTC";
						let amount = Amount::from_sats(btc_amt.to_sat())
							.map_err(|_| ParseError::InvalidInstructions(err))?;

						if onchain_amt.is_some() && onchain_amt != Some(amount) {
							let err = "On-chain fallbacks from a lightning BOLT 11 invoice and the amount parameter in a BIP 321 bitcoin: URI differed in their amounts";
							return Err(ParseError::InconsistentInstructions(err));
						}
						onchain_amt = Some(amount);
						ark_amt = Some(amount);
						uri_amt = Some(amount);
					} else {
						let err = "Missing value for an amount parameter in a BIP 321 bitcoin: URI";
						return Err(ParseError::InvalidInstructions(err));
					}
				} else if k.eq_ignore_ascii_case("label") {
					if label.is_some() {
						let err = "Multiple label parameters in a BIP 321 bitcoin: URI";
						return Err(ParseError::InvalidInstructions(err));
					}
					label = v;
				} else if k.eq_ignore_ascii_case("message") {
					if message.is_some() {
						let err = "Multiple message parameters in a BIP 321 bitcoin: URI";
						return Err(ParseError::InvalidInstructions(err));
					}
					message = v;
				}
			}

			if methods.is_empty() {
				return Err(ParseError::UnknownPaymentInstructions);
			}

			// BIP 321's "BOLT 11 invoice with a fallback to on-chain payments" gives the address no
			// amount of its own: it is for the invoice's, rounded up as for an invoice's fallbacks.
			let has_onchain = methods.iter().any(|m| matches!(m, PaymentMethod::OnChain(_)));
			if onchain_amt.is_none() && has_onchain {
				let bolt11_amt_msat = methods.iter().find_map(|method| match method {
					PaymentMethod::LightningBolt11(invoice) => invoice.amount_milli_satoshis(),
					_ => None,
				});
				if let Some(amt_msat) = bolt11_amt_msat {
					let err = "BOLT 11 invoice required an amount greater than 21M BTC";
					onchain_amt = Some(
						Amount::from_sats(amt_msat.div_ceil(1000))
							.map_err(|_| ParseError::InvalidInstructions(err))?,
					);
				}
			}

			let mut min_amt = Amount::MAX;
			let mut max_amt = Amount::ZERO;
			let mut ln_amt = None;
			let mut cashu_amt = None;
			let mut have_amountless_method = false;
			let mut have_non_btc_denominated_method = false;
			for method in methods.iter() {
				let amt = match method {
					PaymentMethod::LightningBolt11(_)
					| PaymentMethod::LightningBolt12(_)
					| PaymentMethod::Cashu(_) => method.amount(),
					PaymentMethod::OnChain(_) => onchain_amt,
					PaymentMethod::Bark(_) => ark_amt,
				};
				if let Some(amt) = amt {
					if amt < min_amt {
						min_amt = amt;
					}
					if amt > max_amt {
						max_amt = amt;
					}
					match method {
						PaymentMethod::LightningBolt11(_) | PaymentMethod::LightningBolt12(_) => {
							if let Some(ln_amt) = ln_amt {
								if ln_amt != amt {
									let err = "Had multiple different amounts in lightning payment methods in a BIP 321 bitcoin: URI";
									return Err(ParseError::InconsistentInstructions(err));
								}
							}
							ln_amt = Some(amt);
						},
						PaymentMethod::Cashu(_) => {
							if let Some(c_amt) = cashu_amt {
								if c_amt != amt {
									let err = "Had multiple different amounts in Cashu payment methods in a BIP 321 bitcoin: URI";
									return Err(ParseError::InconsistentInstructions(err));
								}
							}
							cashu_amt = Some(amt);
						},
						PaymentMethod::OnChain(_) | PaymentMethod::Bark(_) => {},
					}
				} else if method.has_fixed_amount() {
					have_non_btc_denominated_method = true;
				} else {
					have_amountless_method = true;
				}
			}
			// BIP 321's amount is the URI's, so it binds the URI's methods even with no address.
			if let Some(amt) = uri_amt {
				min_amt = min_amt.min(amt);
				max_amt = max_amt.max(amt);
			}
			if have_amountless_method && have_non_btc_denominated_method {
				let err = "Had some payment methods in a BIP 321 bitcoin: URI with required (non-BTC-denominated) amounts, some without";
				return Err(ParseError::InconsistentInstructions(err));
			}
			let cant_have_amt = have_amountless_method || have_non_btc_denominated_method;
			if (min_amt != Amount::MAX || max_amt != Amount::ZERO) && cant_have_amt {
				let err = "Had some payment methods in a BIP 321 bitcoin: URI with required amounts, some without";
				return Err(ParseError::InconsistentInstructions(err));
			}
			if max_amt.saturating_sub(min_amt) > MAX_AMOUNT_DIFFERENCE {
				let err = "Payment methods differed in ";
				return Err(ParseError::InconsistentInstructions(err));
			}

			let inner = PaymentInstructionsImpl {
				description,
				methods,
				onchain_amt,
				ark_amt,
				ln_amt,
				cashu_amt,
				lnurl: None,
				pop_callback,
				hrn,
				hrn_proof,
			};
			if !have_amountless_method || have_non_btc_denominated_method {
				Ok(PaymentInstructions::FixedAmount(FixedAmountPaymentInstructions { inner }))
			} else {
				Ok(PaymentInstructions::ConfigurableAmount(ConfigurableAmountPaymentInstructions {
					inner,
				}))
			}
		} else {
			// No parameters were provided, so we just have the on-chain address in the URI body.
			if methods.is_empty() {
				Err(ParseError::UnknownPaymentInstructions)
			} else {
				let inner = PaymentInstructionsImpl {
					description,
					methods,
					onchain_amt: None,
					ark_amt: None,
					ln_amt: None,
					cashu_amt: None,
					lnurl: None,
					pop_callback,
					hrn,
					hrn_proof,
				};
				Ok(PaymentInstructions::ConfigurableAmount(ConfigurableAmountPaymentInstructions {
					inner,
				}))
			}
		}
	} else if uri_proto.eq_ignore_ascii_case("lightning") {
		// Though there is no specification, lightning: URIs generally only include BOLT 11
		// invoices.
		let invoice =
			Bolt11Invoice::from_str(uri_suffix.unwrap_or("")).map_err(ParseError::InvalidBolt11)?;
		let (description, amounts, method_iter) = instructions_from_bolt11(invoice, network)?;
		let inner = PaymentInstructionsImpl {
			description,
			methods: method_iter.collect(),
			onchain_amt: amounts.fallbacks_amount,
			ark_amt: None,
			ln_amt: amounts.ln_amount,
			cashu_amt: None,
			lnurl: None,
			pop_callback: None,
			hrn,
			hrn_proof,
		};
		if amounts.ln_amount.is_some() {
			Ok(PaymentInstructions::FixedAmount(FixedAmountPaymentInstructions { inner }))
		} else {
			Ok(PaymentInstructions::ConfigurableAmount(ConfigurableAmountPaymentInstructions {
				inner,
			}))
		}
	} else if let Ok(addr) = Address::from_str(instructions) {
		let address = require_onchain_network(addr, network)?;
		Ok(PaymentInstructions::ConfigurableAmount(ConfigurableAmountPaymentInstructions {
			inner: PaymentInstructionsImpl {
				description: None,
				methods: vec![PaymentMethod::OnChain(address)],
				onchain_amt: None,
				ark_amt: None,
				ln_amt: None,
				cashu_amt: None,
				lnurl: None,
				pop_callback: None,
				hrn,
				hrn_proof,
			},
		}))
	} else if let Ok(addr) = ark::BarkAddress::from_str(instructions) {
		let address = require_bark_network(addr, network)?;
		Ok(PaymentInstructions::ConfigurableAmount(ConfigurableAmountPaymentInstructions {
			inner: PaymentInstructionsImpl {
				description: None,
				methods: vec![PaymentMethod::Bark(address)],
				onchain_amt: None,
				ark_amt: None,
				ln_amt: None,
				cashu_amt: None,
				lnurl: None,
				pop_callback: None,
				hrn,
				hrn_proof,
			},
		}))
	} else if let Ok(invoice) = Bolt11Invoice::from_str(instructions) {
		let (description, amounts, method_iter) = instructions_from_bolt11(invoice, network)?;
		let inner = PaymentInstructionsImpl {
			description,
			methods: method_iter.collect(),
			onchain_amt: amounts.fallbacks_amount,
			ark_amt: None,
			ln_amt: amounts.ln_amount,
			cashu_amt: None,
			lnurl: None,
			pop_callback: None,
			hrn,
			hrn_proof,
		};
		if amounts.ln_amount.is_some() {
			Ok(PaymentInstructions::FixedAmount(FixedAmountPaymentInstructions { inner }))
		} else {
			Ok(PaymentInstructions::ConfigurableAmount(ConfigurableAmountPaymentInstructions {
				inner,
			}))
		}
	} else if let Ok(creq) = cashu::CashuPaymentRequest::from_str(instructions) {
		let has_amt = creq.amount.is_some()
			&& (creq.unit == Some(cashu::CurrencyUnit::Sat)
				|| creq.unit == Some(cashu::CurrencyUnit::Msat));
		let description = creq.description.clone();
		let cashu_amt = if has_amt {
			match creq.unit {
				Some(cashu::CurrencyUnit::Sat) => {
					creq.amount.and_then(|a| Amount::from_sats(a).ok())
				},
				Some(cashu::CurrencyUnit::Msat) => {
					creq.amount.and_then(|a| Amount::from_milli_sats(a).ok())
				},
				_ => None,
			}
		} else {
			None
		};
		let inner = PaymentInstructionsImpl {
			description,
			methods: vec![PaymentMethod::Cashu(creq)],
			onchain_amt: None,
			ark_amt: None,
			ln_amt: None,
			cashu_amt,
			lnurl: None,
			pop_callback: None,
			hrn,
			hrn_proof,
		};
		if has_amt {
			Ok(PaymentInstructions::FixedAmount(FixedAmountPaymentInstructions { inner }))
		} else {
			Ok(PaymentInstructions::ConfigurableAmount(ConfigurableAmountPaymentInstructions {
				inner,
			}))
		}
	} else if let Ok(offer) = Offer::from_str(instructions) {
		let has_amt = offer.amount().is_some();
		let (description, method) = check_offer(offer, network)?;
		let inner = PaymentInstructionsImpl {
			ln_amt: method.amount(),
			description,
			methods: vec![method],
			onchain_amt: None,
			ark_amt: None,
			cashu_amt: None,
			lnurl: None,
			pop_callback: None,
			hrn,
			hrn_proof,
		};
		if has_amt {
			Ok(PaymentInstructions::FixedAmount(FixedAmountPaymentInstructions { inner }))
		} else {
			Ok(PaymentInstructions::ConfigurableAmount(ConfigurableAmountPaymentInstructions {
				inner,
			}))
		}
	} else {
		Err(ParseError::UnknownPaymentInstructions)
	}
}

impl PaymentInstructions {
	/// Resolves a string into [`PaymentInstructions`].
	pub async fn parse<H: HrnResolver>(
		instructions: &str, network: Network, hrn_resolver: &H,
		supports_proof_of_payment_callbacks: bool,
	) -> Result<PaymentInstructions, ParseError> {
		let supports_pops = supports_proof_of_payment_callbacks;
		let instructions = without_bitcoin_fragment(instructions);
		let (uri_proto, _uri_suffix) = split_once(instructions, ':');

		if let Ok(hrn) = HumanReadableName::from_encoded(instructions) {
			let resolution = hrn_resolver.resolve_hrn(&hrn).await;
			let resolution = resolution.map_err(ParseError::HrnResolutionError)?;
			match resolution {
				HrnResolution::DNSSEC { proof, result } => {
					parse_resolved_instructions(&result, network, supports_pops, Some(hrn), proof)
				},
				HrnResolution::LNURLPay {
					min_value,
					max_value,
					expected_description_hash,
					recipient_description,
					callback,
				} => {
					check_lnurl_url(&callback)?;
					let inner = PaymentInstructionsImpl {
						description: recipient_description,
						methods: Vec::new(),
						lnurl: Some((callback, expected_description_hash, min_value, max_value)),
						onchain_amt: None,
						ark_amt: None,
						ln_amt: None,
						cashu_amt: None,
						pop_callback: None,
						hrn: Some(hrn),
						hrn_proof: None,
					};
					Ok(PaymentInstructions::ConfigurableAmount(
						ConfigurableAmountPaymentInstructions { inner },
					))
				},
			}
		} else if uri_proto.eq_ignore_ascii_case("bitcoin") {
			// If it looks like a BIP 353 URI, jump straight to parsing it and ignore any LNURL
			// overrides.
			parse_resolved_instructions(instructions, network, supports_pops, None, None)
		} else if let Some(idx) = instructions.to_ascii_lowercase().rfind("lnurl") {
			let mut lnurl_str = &instructions[idx..];
			// first try to decode as a bech32-encoded lnurl, if that fails, try to drop a
			// trailing `&` and decode again, this could a http query param
			if let Some(idx) = lnurl_str.find('&') {
				lnurl_str = &lnurl_str[..idx];
			}
			if let Some(idx) = lnurl_str.find('#') {
				lnurl_str = &lnurl_str[..idx];
			}
			if let Ok((_, data)) = bitcoin::bech32::decode(lnurl_str) {
				let url = String::from_utf8(data)
					.map_err(|_| ParseError::InvalidLnurl("Not utf-8 encoded string"))?;
				check_lnurl_url(&url)?;
				let resolution = hrn_resolver.resolve_lnurl(&url).await;
				let resolution = resolution.map_err(ParseError::HrnResolutionError)?;
				match resolution {
					HrnResolution::DNSSEC { .. } => Err(ParseError::HrnResolutionError(
						"Unexpected return when resolving lnurl",
					)),
					HrnResolution::LNURLPay {
						min_value,
						max_value,
						expected_description_hash,
						recipient_description,
						callback,
					} => {
						check_lnurl_url(&callback)?;
						let inner = PaymentInstructionsImpl {
							description: recipient_description,
							methods: Vec::new(),
							lnurl: Some((
								callback,
								expected_description_hash,
								min_value,
								max_value,
							)),
							onchain_amt: None,
							ark_amt: None,
							ln_amt: None,
							cashu_amt: None,
							pop_callback: None,
							hrn: None,
							hrn_proof: None,
						};
						Ok(PaymentInstructions::ConfigurableAmount(
							ConfigurableAmountPaymentInstructions { inner },
						))
					},
				}
			} else {
				parse_resolved_instructions(instructions, network, supports_pops, None, None)
			}
		} else {
			parse_resolved_instructions(instructions, network, supports_pops, None, None)
		}
	}
}

#[cfg(test)]
mod tests {
	use alloc::format;
	use alloc::str::FromStr;
	#[cfg(not(feature = "std"))]
	use alloc::string::ToString;

	use super::*;

	use crate::hrn_resolution::DummyHrnResolver;
	#[cfg(feature = "std")]
	use crate::hrn_resolution::{HrnResolutionFuture, LNURLResolutionFuture};

	const SAMPLE_INVOICE_WITH_FALLBACK: &str = "lnbc20m1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqhp58yjmdan79s6qqdhdzgynm4zwqd5d7xmw5fk98klysy043l2ahrqsfpp3qjmp7lwpagxun9pygexvgpjdc4jdj85fr9yq20q82gphp2nflc7jtzrcazrra7wwgzxqc8u7754cdlpfrmccae92qgzqvzq2ps8pqqqqqqpqqqqq9qqqvpeuqafqxu92d8lr6fvg0r5gv0heeeqgcrqlnm6jhphu9y00rrhy4grqszsvpcgpy9qqqqqqgqqqqq7qqzq9qrsgqdfjcdk6w3ak5pca9hwfwfh63zrrz06wwfya0ydlzpgzxkn5xagsqz7x9j4jwe7yj7vaf2k9lqsdk45kts2fd0fkr28am0u4w95tt2nsq76cqw0";
	const SAMPLE_INVOICE: &str = "lnbc20m1pn7qa2ndqqnp4q0d3p2sfluzdx45tqcsh2pu5qc7lgq0xs578ngs6s0s68ua4h7cvspp5kwzshmne5zw3lnfqdk8cv26mg9ndjapqzhcxn2wtn9d6ew5e2jfqsp5h3u5f0l522vs488h6n8zm5ca2lkpva532fnl2kp4wnvsuq445erq9qyysgqcqpcxqppz4395v2sjh3t5pzckgeelk9qf0z3fm9jzxtjqpqygayt4xyy7tpjvq5pe7f6727du2mg3t2tfe0cd53de2027ff7es7smtew8xx5x2spwuvkdz";
	const SAMPLE_OFFER: &str = "lno1qgs0v8hw8d368q9yw7sx8tejk2aujlyll8cp7tzzyh5h8xyppqqqqqqgqvqcdgq2qenxzatrv46pvggrv64u366d5c0rr2xjc3fq6vw2hh6ce3f9p7z4v4ee0u7avfynjw9q";
	const SAMPLE_BIP21: &str = "bitcoin:1andreas3batLhQa2FawWjeyjCqyBzypd?amount=50&label=Luke-Jr&message=Donation%20for%20project%20xyz";

	// lnurl encoding of http://example.com/.well-known/lnurlp/test
	#[cfg(feature = "std")]
	const SAMPLE_LNURL_PLAINTEXT_HTTP: &str =
		"LNURL1DP68GUP69UHK27RPD4CXCEFWVDHK6TEWWAJKCMPDDDHX7AMW9AKXUATJD3CZ7AR9WD6QXQHN6Q";

	const SAMPLE_LNURL: &str = "LNURL1DP68GURN8GHJ7MRWW4EXCTNDW46XJMNEDEJHGTNRDAKJ7TNHV4KXCTTTDEHHWM30D3H82UNVWQHHYETXW4HXG0AH8NK";
	#[cfg(feature = "http")]
	const SAMPLE_LNURL_LN_PREFIX: &str = "lightning:LNURL1DP68GURN8GHJ7MRWW4EXCTNDW46XJMNEDEJHGTNRDAKJ7TNHV4KXCTTTDEHHWM30D3H82UNVWQHHYETXW4HXG0AH8NK";
	#[cfg(feature = "http")]
	const SAMPLE_LNURL_FALLBACK: &str = "https://service.com/giftcard/redeem?id=123&lightning=LNURL1DP68GURN8GHJ7MRWW4EXCTNDW46XJMNEDEJHGTNRDAKJ7TNHV4KXCTTTDEHHWM30D3H82UNVWQHHYETXW4HXG0AH8NK";
	#[cfg(feature = "http")]
	const SAMPLE_LNURL_FALLBACK_WITH_AND: &str = "https://service.com/giftcard/redeem?id=123&lightning=LNURL1DP68GURN8GHJ7MRWW4EXCTNDW46XJMNEDEJHGTNRDAKJ7TNHV4KXCTTTDEHHWM30D3H82UNVWQHHYETXW4HXG0AH8NK&extra=my_extra_param";
	#[cfg(feature = "http")]
	const SAMPLE_LNURL_FALLBACK_WITH_HASHTAG: &str = "https://service.com/giftcard/redeem?id=123&lightning=LNURL1DP68GURN8GHJ7MRWW4EXCTNDW46XJMNEDEJHGTNRDAKJ7TNHV4KXCTTTDEHHWM30D3H82UNVWQHHYETXW4HXG0AH8NK#extra=my_extra_param";
	#[cfg(feature = "http")]
	const SAMPLE_LNURL_FALLBACK_WITH_BOTH: &str = "https://service.com/giftcard/redeem?id=123&lightning=LNURL1DP68GURN8GHJ7MRWW4EXCTNDW46XJMNEDEJHGTNRDAKJ7TNHV4KXCTTTDEHHWM30D3H82UNVWQHHYETXW4HXG0AH8NK&extra=my_extra_param#extra2=another_extra_param";

	const SAMPLE_BIP21_WITH_INVOICE: &str = "bitcoin:BC1QYLH3U67J673H6Y6ALV70M0PL2YZ53TZHVXGG7U?amount=0.00001&label=sbddesign%3A%20For%20lunch%20Tuesday&message=For%20lunch%20Tuesday&lightning=LNBC10U1P3PJ257PP5YZTKWJCZ5FTL5LAXKAV23ZMZEKAW37ZK6KMV80PK4XAEV5QHTZ7QDPDWD3XGER9WD5KWM36YPRX7U3QD36KUCMGYP282ETNV3SHJCQZPGXQYZ5VQSP5USYC4LK9CHSFP53KVCNVQ456GANH60D89REYKDNGSMTJ6YW3NHVQ9QYYSSQJCEWM5CJWZ4A6RFJX77C490YCED6PEMK0UPKXHY89CMM7SCT66K8GNEANWYKZGDRWRFJE69H9U5U0W57RRCSYSAS7GADWMZXC8C6T0SPJAZUP6";
	const SAMPLE_BIP21_WITH_INVOICE_ADDR: &str = "bc1qylh3u67j673h6y6alv70m0pl2yz53tzhvxgg7u";
	#[cfg(not(feature = "std"))]
	const SAMPLE_BIP21_WITH_INVOICE_INVOICE: &str = "lnbc10u1p3pj257pp5yztkwjcz5ftl5laxkav23zmzekaw37zk6kmv80pk4xaev5qhtz7qdpdwd3xger9wd5kwm36yprx7u3qd36kucmgyp282etnv3shjcqzpgxqyz5vqsp5usyc4lk9chsfp53kvcnvq456ganh60d89reykdngsmtj6yw3nhvq9qyyssqjcewm5cjwz4a6rfjx77c490yced6pemk0upkxhy89cmm7sct66k8gneanwykzgdrwrfje69h9u5u0w57rrcsysas7gadwmzxc8c6t0spjazup6";

	const SAMPLE_BIP21_WITH_INVOICE_AND_LABEL: &str = "bitcoin:tb1p0vztr8q25czuka5u4ta5pqu0h8dxkf72mam89cpg4tg40fm8wgmqp3gv99?amount=0.000001&label=yooo&lightning=lntbs1u1pjrww6fdq809hk7mcnp4qvwggxr0fsueyrcer4x075walsv93vqvn3vlg9etesx287x6ddy4xpp5a3drwdx2fmkkgmuenpvmynnl7uf09jmgvtlg86ckkvgn99ajqgtssp5gr3aghgjxlwshnqwqn39c2cz5hw4cnsnzxdjn7kywl40rru4mjdq9qyysgqcqpcxqrpwurzjqfgtsj42x8an5zujpxvfhp9ngwm7u5lu8lvzfucjhex4pq8ysj5q2qqqqyqqv9cqqsqqqqlgqqqqqqqqfqzgl9zq04nzpxyvdr8vj3h98gvnj3luanj2cxcra0q2th4xjsxmtj8k3582l67xq9ffz5586f3nm5ax58xaqjg6rjcj2vzvx2q39v9eqpn0wx54";

	#[tokio::test]
	async fn parse_cashu() {
		let creq = "CREQB1QYQQWER9D4HNZV3NQGQQSQQQQQQQQQQRAQPSQQGQQSQQZQG9QQVXSAR5WPEN5TE0D45KUAPWV4UXZMTSD3JJUCM0D5RQQRJRDANXVET9YPCXZ7TDV4H8GXHR3TQ";
		let parsed = PaymentInstructions::parse(creq, Network::Bitcoin, &DummyHrnResolver, false)
			.await
			.unwrap();

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!("Expected FixedAmount for Cashu with amount"),
		};

		assert_eq!(parsed.methods().len(), 1);
		assert_eq!(parsed.cashu_payment_amount(), Some(Amount::from_sats(1000).unwrap()));
		// Max amount should pick up the cashu amount
		assert_eq!(parsed.max_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.recipient_description(), Some("Coffee payment"));

		if let PaymentMethod::Cashu(req) = &parsed.methods()[0] {
			assert_eq!(req.amount, Some(1000));
			assert_eq!(req.unit, Some(cashu::CurrencyUnit::Sat));
		} else {
			panic!("Wrong method type");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_with_creq() {
		let creq = "CREQB1QYQQWER9D4HNZV3NQGQQSQQQQQQQQQQRAQPSQQGQQSQQZQG9QQVXSAR5WPEN5TE0D45KUAPWV4UXZMTSD3JJUCM0D5RQQRJRDANXVET9YPCXZ7TDV4H8GXHR3TQ";
		let uri = format!("bitcoin:?creq={}", creq);

		let parsed = PaymentInstructions::parse(&uri, Network::Bitcoin, &DummyHrnResolver, false)
			.await
			.unwrap();

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!("Expected FixedAmount"),
		};

		assert_eq!(parsed.methods().len(), 1);
		assert_eq!(parsed.max_amount(), Some(Amount::from_sats(1000).unwrap()));
		if let PaymentMethod::Cashu(_) = &parsed.methods()[0] {
			// ok
		} else {
			panic!("Wrong method");
		}
	}

	#[tokio::test]
	async fn parse_address() {
		let addr_str = "1andreas3batLhQa2FawWjeyjCqyBzypd";
		let parsed =
			PaymentInstructions::parse(&addr_str, Network::Bitcoin, &DummyHrnResolver, false)
				.await
				.unwrap();

		assert_eq!(parsed.recipient_description(), None);

		let amount = Amount::from_sats(10_000).unwrap();

		let resolved = match parsed {
			PaymentInstructions::ConfigurableAmount(parsed) => {
				assert_eq!(parsed.min_amt(), None);
				assert_eq!(parsed.min_amt(), None);
				assert_eq!(parsed.methods().collect::<Vec<_>>().len(), 1);
				parsed.set_amount(amount, &DummyHrnResolver).await.unwrap()
			},
			_ => panic!(),
		};

		assert_eq!(resolved.methods().len(), 1);
		assert_eq!(resolved.onchain_payment_amount(), Some(amount));
		if let PaymentMethod::OnChain(address) = &resolved.methods()[0] {
			assert_eq!(*address, Address::from_str(addr_str).unwrap().assume_checked());
		} else {
			panic!("Wrong method");
		}
	}

	#[tokio::test]
	async fn parse_bark_address() {
		let addr_str = "ark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mqkr4cf5";
		let parsed =
			PaymentInstructions::parse(addr_str, Network::Bitcoin, &DummyHrnResolver, false)
				.await
				.unwrap();

		let resolved = match parsed {
			PaymentInstructions::ConfigurableAmount(parsed) => {
				assert_eq!(parsed.methods().count(), 1);
				parsed.set_amount(Amount::from_sats(10).unwrap(), &DummyHrnResolver).await.unwrap()
			},
			_ => panic!(),
		};

		assert_eq!(resolved.ark_payment_amount(), Some(Amount::from_sats(10).unwrap()));
		if let PaymentMethod::Bark(address) = &resolved.methods()[0] {
			assert_eq!(address.to_string(), addr_str);
		} else {
			panic!("Wrong method");
		}
	}

	#[tokio::test]
	async fn parse_testnet_bark_address() {
		let addr_str = "tark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mq47jn9z";
		let parsed =
			PaymentInstructions::parse(addr_str, Network::Signet, &DummyHrnResolver, false)
				.await
				.unwrap();

		assert!(matches!(parsed, PaymentInstructions::ConfigurableAmount(_)));
		if let PaymentInstructions::ConfigurableAmount(parsed) = parsed {
			if !matches!(
				parsed.methods().next().unwrap(),
				PossiblyResolvedPaymentMethod::Resolved(PaymentMethod::Bark(_))
			) {
				panic!("Wrong method");
			}
		}
		assert!(matches!(
			PaymentInstructions::parse(addr_str, Network::Bitcoin, &DummyHrnResolver, false).await,
			Err(ParseError::WrongNetwork(OtherNetwork::Bark { testnet: true }))
		));
	}

	// Test a handful of ways a lightning invoice might be communicated
	async fn check_ln_invoice(inv: &str) -> Result<PaymentInstructions, ParseError> {
		assert!(inv.chars().all(|c| c.is_ascii_lowercase() || c.is_digit(10)), "{}", inv);
		let resolver = &DummyHrnResolver;
		let raw = PaymentInstructions::parse(inv, Network::Bitcoin, resolver, false).await;

		let ln_uri = format!("lightning:{}", inv);
		let uri = PaymentInstructions::parse(&ln_uri, Network::Bitcoin, resolver, false).await;
		assert_eq!(raw, uri);

		let ln_uri = format!("LIGHTNING:{}", inv);
		let uri = PaymentInstructions::parse(&ln_uri, Network::Bitcoin, resolver, false).await;
		assert_eq!(raw, uri);

		let ln_uri = ln_uri.to_uppercase();
		let uri = PaymentInstructions::parse(&ln_uri, Network::Bitcoin, resolver, false).await;
		assert_eq!(raw, uri);

		let btc_uri = format!("bitcoin:?lightning={}", inv);
		let uri = PaymentInstructions::parse(&btc_uri, Network::Bitcoin, resolver, false).await;
		assert_eq!(raw, uri);

		let btc_uri = btc_uri.to_uppercase();
		let uri = PaymentInstructions::parse(&btc_uri, Network::Bitcoin, resolver, false).await;
		assert_eq!(raw, uri);

		let btc_uri = format!("bitcoin:?req-lightning={}", inv);
		let uri = PaymentInstructions::parse(&btc_uri, Network::Bitcoin, resolver, false).await;
		assert_eq!(raw, uri);

		let btc_uri = btc_uri.to_uppercase();
		let uri = PaymentInstructions::parse(&btc_uri, Network::Bitcoin, resolver, false).await;
		assert_eq!(raw, uri);

		raw
	}

	#[cfg(not(feature = "std"))]
	#[tokio::test]
	async fn parse_invoice() {
		let invoice = Bolt11Invoice::from_str(SAMPLE_INVOICE).unwrap();
		let parsed = check_ln_invoice(SAMPLE_INVOICE).await.unwrap();

		let amt = invoice.amount_milli_satoshis().map(Amount::from_milli_sats).unwrap().unwrap();

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!(),
		};

		assert_eq!(parsed.methods().len(), 1);
		assert_eq!(parsed.ln_payment_amount().unwrap(), amt);
		assert_eq!(parsed.onchain_payment_amount(), None);
		assert_eq!(parsed.max_amount().unwrap(), amt);
		assert_eq!(parsed.recipient_description(), Some(""));
		assert!(matches!(&parsed.methods()[0], &PaymentMethod::LightningBolt11(_)));
	}

	#[cfg(feature = "std")]
	#[tokio::test]
	async fn parse_invoice() {
		assert_eq!(check_ln_invoice(SAMPLE_INVOICE).await, Err(ParseError::InstructionsExpired));
	}

	#[cfg(not(feature = "std"))]
	#[tokio::test]
	async fn parse_invoice_with_fallback() {
		let invoice = Bolt11Invoice::from_str(SAMPLE_INVOICE_WITH_FALLBACK).unwrap();
		let parsed = check_ln_invoice(SAMPLE_INVOICE_WITH_FALLBACK).await.unwrap();

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!(),
		};

		assert_eq!(parsed.methods().len(), 2);
		assert_eq!(
			parsed.max_amount().unwrap(),
			invoice.amount_milli_satoshis().map(Amount::from_milli_sats).unwrap().unwrap(),
		);
		assert_eq!(
			parsed.ln_payment_amount().unwrap(),
			invoice.amount_milli_satoshis().map(Amount::from_milli_sats).unwrap().unwrap(),
		);
		assert_eq!(
			parsed.onchain_payment_amount().unwrap(),
			invoice.amount_milli_satoshis().map(Amount::from_milli_sats).unwrap().unwrap(),
		);

		assert_eq!(parsed.recipient_description(), None); // no description for a description hash
		let is_bolt11 = |meth: &&PaymentMethod| matches!(meth, &&PaymentMethod::LightningBolt11(_));
		assert_eq!(parsed.methods().iter().filter(is_bolt11).count(), 1);
		let is_onchain = |meth: &&PaymentMethod| matches!(meth, &&PaymentMethod::OnChain { .. });
		assert_eq!(parsed.methods().iter().filter(is_onchain).count(), 1);
	}

	#[cfg(feature = "std")]
	#[tokio::test]
	async fn parse_invoice_with_fallback() {
		assert_eq!(
			check_ln_invoice(SAMPLE_INVOICE_WITH_FALLBACK).await,
			Err(ParseError::InstructionsExpired),
		);
	}

	// Test a handful of ways a lightning offer might be communicated
	async fn check_ln_offer(offer: &str) -> Result<PaymentInstructions, ParseError> {
		assert!(offer.chars().all(|c| c.is_ascii_lowercase() || c.is_digit(10)), "{}", offer);
		let resolver = &DummyHrnResolver;
		let raw = PaymentInstructions::parse(offer, Network::Signet, resolver, false).await;

		let btc_uri = format!("bitcoin:?lno={}", offer);
		let uri = PaymentInstructions::parse(&btc_uri, Network::Signet, resolver, false).await;
		assert_eq!(raw, uri);

		let btc_uri = btc_uri.to_uppercase();
		let uri = PaymentInstructions::parse(&btc_uri, Network::Signet, resolver, false).await;
		assert_eq!(raw, uri);

		let btc_uri = format!("bitcoin:?req-lno={}", offer);
		let uri = PaymentInstructions::parse(&btc_uri, Network::Signet, resolver, false).await;
		assert_eq!(raw, uri);

		let btc_uri = btc_uri.to_uppercase();
		let uri = PaymentInstructions::parse(&btc_uri, Network::Signet, resolver, false).await;
		assert_eq!(raw, uri);

		raw
	}

	#[tokio::test]
	async fn parse_offer() {
		let offer = Offer::from_str(SAMPLE_OFFER).unwrap();
		let amt_msats = match offer.amount() {
			None => None,
			Some(offer::Amount::Bitcoin { amount_msats }) => Some(amount_msats),
			Some(offer::Amount::Currency { .. }) => panic!(),
		};
		let parsed = check_ln_offer(SAMPLE_OFFER).await.unwrap();

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!(),
		};

		assert_eq!(parsed.methods().len(), 1);
		assert_eq!(
			parsed.methods()[0].amount().unwrap(),
			amt_msats.map(Amount::from_milli_sats).unwrap().unwrap()
		);
		assert_eq!(parsed.recipient_description(), Some("faucet"));
		assert!(matches!(parsed.methods()[0], PaymentMethod::LightningBolt12(_)));
	}

	#[tokio::test]
	async fn parse_bip_21() {
		let parsed =
			PaymentInstructions::parse(SAMPLE_BIP21, Network::Bitcoin, &DummyHrnResolver, false)
				.await
				.unwrap();

		assert_eq!(parsed.recipient_description(), None);

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!(),
		};

		let expected_amount = Amount::from_sats(5_000_000_000).unwrap();

		assert_eq!(parsed.methods().len(), 1);
		assert_eq!(parsed.max_amount(), Some(expected_amount));
		assert_eq!(parsed.ln_payment_amount(), None);
		assert_eq!(parsed.onchain_payment_amount(), Some(expected_amount));
		assert_eq!(parsed.recipient_description(), None);
		assert!(matches!(parsed.methods()[0], PaymentMethod::OnChain(_)));
	}

	#[tokio::test]
	async fn parse_bip_21_with_bark() {
		let addr_str = "ark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mqkr4cf5";
		let uri = format!("bitcoin:?amount=0.00001&ark={}", addr_str);
		let parsed = PaymentInstructions::parse(&uri, Network::Bitcoin, &DummyHrnResolver, false)
			.await
			.unwrap();
		let uppercase_parsed = PaymentInstructions::parse(
			&uri.to_ascii_uppercase(),
			Network::Bitcoin,
			&DummyHrnResolver,
			false,
		)
		.await
		.unwrap();
		assert_eq!(uppercase_parsed, parsed);

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!("Expected FixedAmount"),
		};

		assert_eq!(parsed.max_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.ark_payment_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.methods().len(), 1);
		assert!(matches!(parsed.methods()[0], PaymentMethod::Bark(_)));
	}

	#[tokio::test]
	async fn parse_bip_21_with_tark() {
		let addr_str = "tark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mq47jn9z";
		let uri = format!("bitcoin:?amount=0.00001&tark={}", addr_str);
		let parsed = PaymentInstructions::parse(&uri, Network::Signet, &DummyHrnResolver, false)
			.await
			.unwrap();

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!("Expected FixedAmount"),
		};

		assert_eq!(parsed.max_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.ark_payment_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.methods().len(), 1);
		assert!(matches!(parsed.methods()[0], PaymentMethod::Bark(_)));
	}

	#[tokio::test]
	async fn parse_bip_21_with_multiple_bark_addresses() {
		let addr_str = "ark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mqkr4cf5";
		let uri = format!("bitcoin:?amount=0.00001&ark={}&req-ark={}", addr_str, addr_str);
		let parsed = PaymentInstructions::parse(&uri, Network::Bitcoin, &DummyHrnResolver, false)
			.await
			.unwrap();

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!("Expected FixedAmount"),
		};

		assert_eq!(parsed.max_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.ark_payment_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.methods().len(), 2);
		assert!(parsed.methods().iter().all(|method| matches!(method, PaymentMethod::Bark(_))));
	}

	#[tokio::test]
	async fn parse_bip_21_with_multiple_testnet_bark_addresses() {
		let addr_str = "tark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mq47jn9z";
		let uri = format!("bitcoin:?amount=0.00001&tark={}&req-tark={}", addr_str, addr_str);
		let parsed = PaymentInstructions::parse(&uri, Network::Signet, &DummyHrnResolver, false)
			.await
			.unwrap();

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!("Expected FixedAmount"),
		};

		assert_eq!(parsed.max_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.ark_payment_amount(), Some(Amount::from_sats(1000).unwrap()));
		assert_eq!(parsed.methods().len(), 2);
		assert!(parsed.methods().iter().all(|method| matches!(method, PaymentMethod::Bark(_))));
	}

	#[tokio::test]
	async fn parse_bip_21_with_wrong_network_tark() {
		let addr_str = "tark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mq47jn9z";
		let uri = format!("bitcoin:?tark={}", addr_str);

		assert!(matches!(
			PaymentInstructions::parse(&uri, Network::Bitcoin, &DummyHrnResolver, false).await,
			Err(ParseError::WrongNetwork(OtherNetwork::Bark { testnet: true }))
		));
	}

	#[tokio::test]
	async fn parse_bip_21_rejects_mismatched_bark_hrp() {
		let addr_str = "tark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mq47jn9z";
		let uri = format!("bitcoin:?ark={}", addr_str);

		assert!(matches!(
			PaymentInstructions::parse(&uri, Network::Signet, &DummyHrnResolver, false).await,
			Err(ParseError::InvalidInstructions(_))
		));
	}

	#[tokio::test]
	async fn wrong_network_names_the_invoices_network() {
		let invoice = unexpired_invoice(Some(2_000_000)).to_string();
		for instructions in [
			invoice.clone(),
			format!("lightning:{invoice}"),
			format!("bitcoin:?lightning={invoice}"),
		] {
			assert_eq!(
				PaymentInstructions::parse(
					&instructions,
					Network::Signet,
					&DummyHrnResolver,
					false
				)
				.await,
				Err(ParseError::WrongNetwork(OtherNetwork::Bolt11(Currency::Bitcoin))),
				"{instructions}"
			);
		}
	}

	#[tokio::test]
	async fn wrong_network_names_a_simnet_invoices_currency() {
		let invoice = unexpired_invoice_of(Currency::Simnet, Some(2_000_000)).to_string();
		for network in [Network::Regtest, Network::Signet] {
			assert_eq!(
				PaymentInstructions::parse(&invoice, network, &DummyHrnResolver, false).await,
				Err(ParseError::WrongNetwork(OtherNetwork::Bolt11(Currency::Simnet))),
				"{network}"
			);
		}
	}

	#[tokio::test]
	async fn a_testnet_invoice_is_of_either_testnet() {
		let invoice = unexpired_invoice_of(Currency::BitcoinTestnet, Some(2_000_000));
		for network in [Network::Testnet, Network::Testnet4] {
			let parsed =
				PaymentInstructions::parse(&invoice.to_string(), network, &DummyHrnResolver, false)
					.await;
			let PaymentInstructions::FixedAmount(fixed) = parsed.unwrap() else {
				panic!("{network}: an invoice with an amount is fixed-amount")
			};
			assert_eq!(
				fixed.methods(),
				&[PaymentMethod::LightningBolt11(invoice.clone())],
				"{network}"
			);
		}
	}

	#[tokio::test]
	async fn wrong_network_names_the_offers_chains() {
		let chains = Offer::from_str(SAMPLE_OFFER).unwrap().chains();
		for instructions in [String::from(SAMPLE_OFFER), format!("bitcoin:?lno={SAMPLE_OFFER}")] {
			assert_eq!(
				parse_mainnet(&instructions).await,
				Err(ParseError::WrongNetwork(OtherNetwork::Bolt12(chains.clone()))),
				"{instructions}"
			);
		}
	}

	#[tokio::test]
	async fn wrong_network_names_the_address() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let unchecked = Address::from_str(addr).unwrap();
		for instructions in
			[String::from(addr), format!("bitcoin:{addr}"), format!("bitcoin:?bc={addr}")]
		{
			assert_eq!(
				PaymentInstructions::parse(
					&instructions,
					Network::Signet,
					&DummyHrnResolver,
					false
				)
				.await,
				Err(ParseError::WrongNetwork(OtherNetwork::OnChain(unchecked.clone()))),
				"{instructions}"
			);
		}
	}

	#[tokio::test]
	async fn wrong_network_names_a_mainnet_bark_address() {
		let addr = "ark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mqkr4cf5";
		for instructions in [String::from(addr), format!("bitcoin:?ark={addr}")] {
			assert_eq!(
				PaymentInstructions::parse(
					&instructions,
					Network::Signet,
					&DummyHrnResolver,
					false
				)
				.await,
				Err(ParseError::WrongNetwork(OtherNetwork::Bark { testnet: false })),
				"{instructions}"
			);
		}
	}

	/// A mainnet invoice that is not expired, for `amt_msat` if given.
	fn unexpired_invoice(amt_msat: Option<u64>) -> Bolt11Invoice {
		unexpired_invoice_of(Currency::Bitcoin, amt_msat)
	}

	fn unexpired_invoice_of(currency: Currency, amt_msat: Option<u64>) -> Bolt11Invoice {
		signed_invoice(currency, [1; 32], amt_msat)
	}

	/// A mainnet invoice that is not expired, for `payment_hash` and `amt_msat` if given.
	fn unexpired_invoice_paying(payment_hash: [u8; 32], amt_msat: Option<u64>) -> Bolt11Invoice {
		signed_invoice(Currency::Bitcoin, payment_hash, amt_msat)
	}

	fn signed_invoice(
		currency: Currency, payment_hash: [u8; 32], amt_msat: Option<u64>,
	) -> Bolt11Invoice {
		use bitcoin::secp256k1::{Secp256k1, SecretKey};
		use lightning::types::payment::{PaymentHash, PaymentSecret};
		use lightning_invoice::InvoiceBuilder;

		let secp = Secp256k1::new();
		let key = SecretKey::from_slice(&[42; 32]).unwrap();
		let builder = InvoiceBuilder::new(currency)
			.description(String::new())
			.payment_hash(PaymentHash(payment_hash))
			.payment_secret(PaymentSecret([2; 32]))
			.duration_since_epoch(Duration::from_secs(1_700_000_000))
			.expiry_time(Duration::from_secs(u32::MAX.into()))
			.min_final_cltv_expiry_delta(144);
		let sign = |hash: &_| secp.sign_ecdsa_recoverable(hash, &key);
		match amt_msat {
			Some(amt_msat) => builder.amount_milli_satoshis(amt_msat).build_signed(sign),
			None => builder.build_signed(sign),
		}
		.unwrap()
	}

	async fn parse_mainnet(instructions: &str) -> Result<PaymentInstructions, ParseError> {
		PaymentInstructions::parse(instructions, Network::Bitcoin, &DummyHrnResolver, false).await
	}

	#[tokio::test]
	async fn parse_bip_21_address_without_amount_takes_the_invoices() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let invoice = unexpired_invoice(Some(2_000_000)).to_string();
		let uris = [
			format!("bitcoin:{addr}?lightning={invoice}"),
			format!("bitcoin:?bc={addr}&lightning={invoice}"),
			format!("BITCOIN:{}?LIGHTNING={}", addr.to_uppercase(), invoice.to_uppercase()),
		];
		let expected_amount = Amount::from_sats(2_000).unwrap();
		for uri in uris {
			let parsed = match parse_mainnet(&uri).await {
				Ok(PaymentInstructions::FixedAmount(parsed)) => parsed,
				other => panic!("{uri}: {other:?}"),
			};
			assert_eq!(parsed.ln_payment_amount(), Some(expected_amount), "{uri}");
			assert_eq!(parsed.onchain_payment_amount(), Some(expected_amount), "{uri}");
			assert_eq!(parsed.methods().len(), 2, "{uri}");
			assert!(matches!(parsed.methods()[0], PaymentMethod::OnChain(_)), "{uri}");
			assert!(matches!(parsed.methods()[1], PaymentMethod::LightningBolt11(_)), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_address_rounds_the_invoice_amount_up_to_whole_sats() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let invoice = unexpired_invoice(Some(1_500));
		let parsed = match parse_mainnet(&format!("bitcoin:{addr}?lightning={invoice}")).await {
			Ok(PaymentInstructions::FixedAmount(parsed)) => parsed,
			other => panic!("{other:?}"),
		};
		assert_eq!(parsed.ln_payment_amount(), Some(Amount::from_milli_sats(1_500).unwrap()));
		assert_eq!(parsed.onchain_payment_amount(), Some(Amount::from_sats(2).unwrap()));
	}

	#[tokio::test]
	async fn parse_bip_21_address_beside_an_amountless_invoice_stays_configurable() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let invoice = unexpired_invoice(None);
		let parsed = parse_mainnet(&format!("bitcoin:{addr}?lightning={invoice}")).await;
		match parsed {
			Ok(PaymentInstructions::ConfigurableAmount(parsed)) => {
				assert_eq!(parsed.min_amt(), None);
				assert_eq!(parsed.max_amt(), None);
			},
			other => panic!("{other:?}"),
		}
	}

	#[tokio::test]
	async fn parse_bip_21_address_beside_an_offer_with_an_amount_is_inconsistent() {
		let addr = "tb1p0vztr8q25czuka5u4ta5pqu0h8dxkf72mam89cpg4tg40fm8wgmqp3gv99";
		let uri = format!("bitcoin:{addr}?lno={SAMPLE_OFFER}");
		assert!(matches!(
			PaymentInstructions::parse(&uri, Network::Signet, &DummyHrnResolver, false).await,
			Err(ParseError::InconsistentInstructions(_))
		));
	}

	#[tokio::test]
	async fn parse_bip_21_invoices_of_different_amounts_are_inconsistent() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let first = unexpired_invoice(Some(2_000_000));
		let second = unexpired_invoice(Some(3_000_000));
		assert!(matches!(
			parse_mainnet(&format!("bitcoin:{addr}?lightning={first}&lightning={second}")).await,
			Err(ParseError::InconsistentInstructions(_))
		));
	}

	/// The reasons the amount checks give in `parse_resolved_instructions`.
	const WHY_DIFFERED: &str = "Payment methods differed in ";
	const WHY_AMOUNTLESS: &str =
		"Had some payment methods in a BIP 321 bitcoin: URI with required amounts, some without";

	#[tokio::test]
	async fn parse_bip_21_amount_without_an_address_binds_the_invoice() {
		let agreeing = unexpired_invoice(Some(1_000_000));
		let parsed =
			match parse_mainnet(&format!("bitcoin:?amount=0.00001&lightning={agreeing}")).await {
				Ok(PaymentInstructions::FixedAmount(parsed)) => parsed,
				other => panic!("{other:?}"),
			};
		assert_eq!(parsed.ln_payment_amount(), Some(Amount::from_sats(1_000).unwrap()));

		for (amt_msat, why) in [(Some(2_000_000), WHY_DIFFERED), (None, WHY_AMOUNTLESS)] {
			let invoice = unexpired_invoice(amt_msat);
			let uri = format!("bitcoin:?amount=0.00001&lightning={invoice}");
			let refused = parse_mainnet(&uri).await.err();
			assert_eq!(refused, Some(ParseError::InconsistentInstructions(why)), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_amount_without_an_address_may_differ_by_max_amount_difference() {
		let within = unexpired_invoice(Some(1_100_000));
		let uri = format!("bitcoin:?amount=0.00001&lightning={within}");
		assert!(matches!(parse_mainnet(&uri).await, Ok(PaymentInstructions::FixedAmount(_))));

		let past = unexpired_invoice(Some(1_100_001));
		let uri = format!("bitcoin:?amount=0.00001&lightning={past}");
		let refused = parse_mainnet(&uri).await.err();
		assert_eq!(refused, Some(ParseError::InconsistentInstructions(WHY_DIFFERED)));
	}

	#[tokio::test]
	async fn parse_bip_21_amount_beside_an_amountless_offer_is_inconsistent() {
		use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
		let key = SecretKey::from_slice(&[42; 32]).unwrap();
		let offer = offer::OfferBuilder::new(PublicKey::from_secret_key(&Secp256k1::new(), &key))
			.build()
			.unwrap();
		let uri = format!("bitcoin:?amount=0.00001&lno={offer}");
		let refused = parse_mainnet(&uri).await.err();
		assert_eq!(refused, Some(ParseError::InconsistentInstructions(WHY_AMOUNTLESS)));
	}

	/// A resolver that counts its calls and resolves every name over DNSSEC to `uri`.
	struct CountingResolver {
		uri: String,
		hrns: core::sync::atomic::AtomicUsize,
		lnurls: core::sync::atomic::AtomicUsize,
	}

	impl CountingResolver {
		fn new(uri: String) -> Self {
			Self { uri, hrns: Default::default(), lnurls: Default::default() }
		}

		fn calls(&self) -> (usize, usize) {
			use core::sync::atomic::Ordering::Relaxed;
			(self.hrns.load(Relaxed), self.lnurls.load(Relaxed))
		}
	}

	impl HrnResolver for CountingResolver {
		fn resolve_hrn<'a>(
			&'a self, _: &'a HumanReadableName,
		) -> crate::hrn_resolution::HrnResolutionFuture<'a> {
			self.hrns.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
			let result = self.uri.clone();
			alloc::boxed::Box::pin(async move { Ok(HrnResolution::DNSSEC { proof: None, result }) })
		}

		fn resolve_lnurl<'a>(
			&'a self, _: &'a str,
		) -> crate::hrn_resolution::HrnResolutionFuture<'a> {
			self.lnurls.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
			alloc::boxed::Box::pin(async { Err("LNURL resolution not supported") })
		}

		fn resolve_lnurl_to_invoice<'a>(
			&'a self, _: String, _: Amount, _: [u8; 32],
		) -> crate::hrn_resolution::LNURLResolutionFuture<'a> {
			alloc::boxed::Box::pin(async { Err("LNURL resolution not supported") })
		}
	}

	#[tokio::test]
	async fn parse_bip_21_ignores_the_fragment() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let invoice = unexpired_invoice(Some(2_000_000));
		let two_thousand = Some(Amount::from_sats(2_000).unwrap());
		let onchain_only = [
			(
				format!("bitcoin:{addr}?amount=0.00002&label=shop#&lightning={invoice}"),
				two_thousand,
			),
			(format!("bitcoin:{addr}?amount=0.00002&label=#&lightning={invoice}"), two_thousand),
			(
				format!("BITCOIN:{addr}?AMOUNT=0.00002&LABEL=SHOP#&LIGHTNING={invoice}"),
				two_thousand,
			),
			(format!("bitcoin:{addr}#{SAMPLE_LNURL}"), None),
			(format!("bitcoin:{addr}#x"), None),
		];
		for (uri, amount) in onchain_only {
			let resolver = CountingResolver::new(String::new());
			let parsed = PaymentInstructions::parse(&uri, Network::Bitcoin, &resolver, false).await;
			let methods = parsed.as_ref().map(|parsed| &parsed.inner().methods[..]);
			assert!(matches!(methods, Ok([PaymentMethod::OnChain(_)])), "{uri}: {parsed:?}");
			let onchain_amt = parsed.as_ref().map(|parsed| parsed.inner().onchain_amt);
			assert_eq!(onchain_amt, Ok(amount), "{uri}");
			assert_eq!(resolver.calls(), (0, 0), "{uri}");
		}

		for uri in [
			format!("bitcoin:?label=shop#&lightning={invoice}"),
			format!("bitcoin:?amount=0.00002&label=#&lightning={invoice}"),
		] {
			let resolver = CountingResolver::new(String::new());
			let parsed = PaymentInstructions::parse(&uri, Network::Bitcoin, &resolver, false).await;
			assert_eq!(parsed.err(), Some(ParseError::UnknownPaymentInstructions), "{uri}");
			assert_eq!(resolver.calls(), (0, 0), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_353_ignores_the_resolved_uris_fragment() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let invoice = unexpired_invoice(Some(2_000_000));
		let resolver = CountingResolver::new(format!(
			"bitcoin:{addr}?amount=0.00002&label=shop#&lightning={invoice}"
		));
		let parsed =
			PaymentInstructions::parse("shop@example.com", Network::Bitcoin, &resolver, false)
				.await;
		let methods = parsed.as_ref().map(|parsed| &parsed.inner().methods[..]);
		assert!(matches!(methods, Ok([PaymentMethod::OnChain(_)])), "{parsed:?}");
		assert_eq!(resolver.calls(), (1, 0));
	}

	#[tokio::test]
	async fn parse_bip_21_reads_a_value_without_the_fragment_after_it() {
		let invoice = unexpired_invoice(Some(2_000_000));
		let uri = format!("bitcoin:?lightning={invoice}#x");
		let parsed = PaymentInstructions::parse(&uri, Network::Bitcoin, &DummyHrnResolver, false);
		let parsed = match parsed.await {
			Ok(PaymentInstructions::FixedAmount(parsed)) => parsed,
			other => panic!("{other:?}"),
		};
		assert_eq!(parsed.ln_payment_amount(), Some(Amount::from_sats(2_000).unwrap()));
	}

	#[test]
	fn only_a_bitcoin_uri_loses_its_fragment() {
		assert_eq!(without_bitcoin_fragment("BITCOIN:a?b=c#d"), "BITCOIN:a?b=c");
		assert_eq!(without_bitcoin_fragment("bitcoin#d:a"), "bitcoin#d:a");
		assert_eq!(without_bitcoin_fragment("lightning:a#d"), "lightning:a#d");
	}

	#[tokio::test]
	async fn parse_bip_21_decodes_escaped_unreserved_characters_in_keys() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let invoice = unexpired_invoice(Some(2_000_000));
		let uri = format!("bitcoin:{addr}?%61mount=0.00001&lightning={invoice}");
		assert_eq!(
			parse_mainnet(&uri).await.err(),
			Some(ParseError::InconsistentInstructions(WHY_DIFFERED))
		);

		let uri = format!("bitcoin:{addr}?%61mount=0.00001");
		let parsed = match parse_mainnet(&uri).await {
			Ok(PaymentInstructions::FixedAmount(parsed)) => parsed,
			other => panic!("{other:?}"),
		};
		assert_eq!(parsed.onchain_payment_amount(), Some(Amount::from_sats(1_000).unwrap()));
		let uri = format!("bitcoin:{addr}?%61mount=0.00001&amount=0.00002");
		let why = "Multiple amount parameters in a BIP 321 bitcoin: URI ";
		assert_eq!(parse_mainnet(&uri).await.err(), Some(ParseError::InvalidInstructions(why)));

		let first = unexpired_invoice_paying([3; 32], Some(2_000_000));
		let second = unexpired_invoice_paying([4; 32], Some(2_000_000));
		for uri in [
			format!("bitcoin:?%6Cightning={first}&lightning={second}"),
			format!("bitcoin:?%6cightning={first}&lightning={second}"),
			format!("BITCOIN:?%4CIGHTNING={first}&LIGHTNING={second}"),
		] {
			let parsed = match parse_mainnet(&uri).await {
				Ok(PaymentInstructions::FixedAmount(parsed)) => parsed,
				other => panic!("{uri}: {other:?}"),
			};
			let invoices: Vec<_> = parsed
				.methods()
				.iter()
				.filter_map(|method| match method {
					PaymentMethod::LightningBolt11(invoice) => Some(invoice.payment_hash()),
					_ => None,
				})
				.collect();
			assert_eq!(invoices, [first.payment_hash(), second.payment_hash()], "{uri}");
		}

		for uri in
			[format!("bitcoin:{addr}?%72eq-pop=app:"), format!("bitcoin:{addr}?req%2Dpop=app:")]
		{
			assert_eq!(
				parse_mainnet(&uri).await.err(),
				Some(ParseError::UnknownRequiredParameter),
				"{uri}"
			);
		}
	}

	#[tokio::test]
	async fn parse_bip_21_keeps_other_escapes_in_keys() {
		// `%3D` escapes `=`, which is reserved, so `amount%3D` is another key and is ignored.
		let uri = format!("bitcoin:{SAMPLE_BIP21_WITH_INVOICE_ADDR}?amount%3D=0.00001");
		assert!(matches!(
			parse_mainnet(&uri).await,
			Ok(PaymentInstructions::ConfigurableAmount(_))
		));
	}

	#[tokio::test]
	async fn parse_bip_21_refuses_a_key_a_uri_query_cannot_hold() {
		let unescaped =
			"A query parameter key in a BIP 321 bitcoin: URI was not properly %-encoded";
		let invalid =
			"A query parameter key in a BIP 321 bitcoin: URI held a character a URI query cannot";
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		for key in ["%G1", "x%6", "x%"] {
			let uri = format!("bitcoin:{addr}?{key}=1");
			let refused = parse_mainnet(&uri).await.err();
			assert_eq!(refused, Some(ParseError::InvalidInstructions(unescaped)), "{uri}");
		}

		// WHATWG URL parsers drop a tab, CR or LF in a query, so would read each key as known.
		let invoice = unexpired_invoice(Some(2_000_000));
		let first = unexpired_invoice_paying([3; 32], Some(2_000_000));
		for uri in [
			format!("bitcoin:?am\nount=0.00001&lightning={invoice}"),
			format!("bitcoin:?ligh\ttning={first}&lightning={invoice}"),
			format!("bitcoin:?re\rq-pop=https:evil&lightning={invoice}"),
			format!("bitcoin:?a mount=0.00001&lightning={invoice}"),
			format!("bitcoin:?amöunt=0.00001&lightning={invoice}"),
		] {
			let refused = parse_mainnet(&uri).await.err();
			assert_eq!(refused, Some(ParseError::InvalidInstructions(invalid)), "{uri:?}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_refuses_a_required_label_or_message() {
		let invoice = unexpired_invoice(Some(2_000_000));
		for param in ["req-label=x", "req-message=x", "REQ-LABEL=x", "%72eq-message=x"] {
			let uri = format!("bitcoin:?lightning={invoice}&{param}");
			let refused = parse_mainnet(&uri).await.err();
			assert_eq!(refused, Some(ParseError::UnknownRequiredParameter), "{uri}");
		}

		let uri = format!("bitcoin:?lightning={invoice}&label=x&message=y");
		assert!(matches!(parse_mainnet(&uri).await, Ok(PaymentInstructions::FixedAmount(_))));
	}

	#[tokio::test]
	async fn parse_bip_21_refuses_a_second_label_or_message() {
		let invoice = unexpired_invoice(Some(2_000_000));
		for (params, why) in [
			("label=a&label=b", "Multiple label parameters in a BIP 321 bitcoin: URI"),
			("message=a&message=b", "Multiple message parameters in a BIP 321 bitcoin: URI"),
		] {
			let uri = format!("bitcoin:?lightning={invoice}&{params}");
			let refused = parse_mainnet(&uri).await.err();
			assert_eq!(refused, Some(ParseError::InvalidInstructions(why)), "{uri}");
		}
	}

	async fn parse_with_callbacks(instructions: &str) -> Result<PaymentInstructions, ParseError> {
		PaymentInstructions::parse(instructions, Network::Bitcoin, &DummyHrnResolver, true).await
	}

	#[tokio::test]
	async fn parse_bip_21_drops_an_optional_pop_that_would_open_a_browser() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		for pop in ["https:iwantyouripaddress.com", "https%3aiwantyouripaddress.com", "HTTPS%3A"] {
			let uri = format!("bitcoin:{addr}?pop={pop}");
			for parsed in [parse_mainnet(&uri).await, parse_with_callbacks(&uri).await] {
				let callback = parsed.as_ref().map(|parsed| parsed.inner().pop_callback.clone());
				assert_eq!(callback, Ok(None), "{uri}");
			}
		}

		let invoice = unexpired_invoice(Some(2_000_000));
		for (pop, kept) in [
			("initiatingapp%3a", "initiatingapp:"),
			("callbackuri%3abody%3fpop=", "callbackuri:body?pop="),
			("app%3a%3f", "app:?"),
		] {
			let uri = format!("bitcoin:{addr}?lightning={invoice}&pop={pop}");
			let parsed = parse_with_callbacks(&uri).await;
			let callback = parsed.as_ref().map(|parsed| parsed.inner().pop_callback.as_deref());
			assert_eq!(callback, Ok(Some(kept)), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_refuses_a_required_pop_that_would_open_a_browser() {
		let why = "Proof of payment callback would not have opened a local app";
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		for pop in ["https:evilwebsite.com", "https%3aevilwebsite.com"] {
			let uri = format!("bitcoin:{addr}?req-pop={pop}");
			let refused = parse_with_callbacks(&uri).await.err();
			assert_eq!(refused, Some(ParseError::InvalidInstructions(why)), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_refuses_a_second_pop_after_dropping_the_first() {
		let why = "Multiple proof of payment callbacks appeared in a BIP 321 bitcoin: URI";
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		for params in ["pop=https:x&pop=app:", "pop=https:x&req-pop=app:"] {
			let uri = format!("bitcoin:{addr}?{params}");
			let refused = parse_with_callbacks(&uri).await.err();
			assert_eq!(refused, Some(ParseError::InvalidInstructions(why)), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_refuses_an_optional_pop_that_is_no_uri_prefix() {
		let unencoded =
			"A Proof of Payment URI was not properly %-encoded in a BIP 321 bitcoin: URI";
		let missing = "Missing value for a Proof of Payment instruction in a BIP 321 bitcoin: URI";
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		for (params, why) in [("pop=%ZZ", unencoded), ("pop=%FF", unencoded), ("pop", missing)] {
			let uri = format!("bitcoin:{addr}?{params}");
			let refused = parse_mainnet(&uri).await.err();
			assert_eq!(refused, Some(ParseError::InvalidInstructions(why)), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_with_an_lnurl_beside_the_invoice_takes_the_invoice() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let invoice = unexpired_invoice(Some(2_000_000));
		let upper = invoice.to_string().to_uppercase();
		let uris = [
			format!("bitcoin:?lightning={invoice}&label={SAMPLE_LNURL}"),
			format!("bitcoin:{addr}?lightning={invoice}&message={SAMPLE_LNURL}"),
			format!("BITCOIN:?LIGHTNING={upper}&LABEL={SAMPLE_LNURL}"),
		];
		for uri in uris {
			let parsed = match parse_mainnet(&uri).await {
				Ok(PaymentInstructions::FixedAmount(parsed)) => parsed,
				other => panic!("{uri}: {other:?}"),
			};
			let bolt11 = |method: &PaymentMethod| match method {
				PaymentMethod::LightningBolt11(found) => *found == invoice,
				_ => false,
			};
			assert!(parsed.methods().iter().any(bolt11), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_ignores_an_lnurl_parameter() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let uri = format!("bitcoin:{addr}?lnurl={SAMPLE_LNURL}");
		let parsed = match parse_mainnet(&uri).await {
			Ok(PaymentInstructions::ConfigurableAmount(parsed)) => parsed,
			other => panic!("{other:?}"),
		};
		let methods: Vec<_> = parsed.methods().collect();
		assert!(matches!(
			methods[..],
			[PossiblyResolvedPaymentMethod::Resolved(PaymentMethod::OnChain(_))]
		));
	}

	#[tokio::test]
	async fn parse_bip_21_with_only_an_lnurl_parameter_has_no_method() {
		for uri in
			[format!("bitcoin:?lnurl={SAMPLE_LNURL}"), format!("bitcoin:?label={SAMPLE_LNURL}")]
		{
			let refused = parse_mainnet(&uri).await.err();
			assert_eq!(refused, Some(ParseError::UnknownPaymentInstructions), "{uri}");
		}
	}

	#[tokio::test]
	async fn parse_bip_21_with_an_lnurl_as_lightning_is_an_invalid_bolt11() {
		let addr = SAMPLE_BIP21_WITH_INVOICE_ADDR;
		let uris = [
			format!("bitcoin:?lightning={SAMPLE_LNURL}"),
			format!("bitcoin:{addr}?lightning={SAMPLE_LNURL}"),
		];
		for uri in uris {
			assert!(
				matches!(parse_mainnet(&uri).await, Err(ParseError::InvalidBolt11(_))),
				"{uri}"
			);
		}
	}

	#[cfg(not(feature = "std"))]
	#[tokio::test]
	async fn parse_bip_21_with_invoice() {
		let parsed = PaymentInstructions::parse(
			SAMPLE_BIP21_WITH_INVOICE,
			Network::Bitcoin,
			&DummyHrnResolver,
			false,
		)
		.await
		.unwrap();

		assert_eq!(parsed.recipient_description(), Some("sbddesign: For lunch Tuesday"));

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!(),
		};

		let expected_amount = Amount::from_milli_sats(1_000_000).unwrap();

		assert_eq!(parsed.methods().len(), 2);
		assert_eq!(parsed.onchain_payment_amount(), Some(expected_amount));
		assert_eq!(parsed.ln_payment_amount(), Some(expected_amount));
		assert_eq!(parsed.max_amount(), Some(expected_amount));
		assert_eq!(parsed.recipient_description(), Some("sbddesign: For lunch Tuesday"));
		if let PaymentMethod::OnChain(address) = &parsed.methods()[0] {
			assert_eq!(address.to_string(), SAMPLE_BIP21_WITH_INVOICE_ADDR);
		} else {
			panic!("Missing on-chain (or order changed)");
		}
		if let PaymentMethod::LightningBolt11(inv) = &parsed.methods()[1] {
			assert_eq!(inv.to_string(), SAMPLE_BIP21_WITH_INVOICE_INVOICE);
		} else {
			panic!("Missing invoice (or order changed)");
		}
	}

	#[cfg(feature = "std")]
	#[tokio::test]
	async fn parse_bip_21_with_invoice() {
		assert_eq!(
			PaymentInstructions::parse(
				SAMPLE_BIP21_WITH_INVOICE,
				Network::Bitcoin,
				&DummyHrnResolver,
				false,
			)
			.await,
			Err(ParseError::InstructionsExpired),
		);
	}

	#[cfg(not(feature = "std"))]
	#[tokio::test]
	async fn parse_bip_21_with_invoice_with_label() {
		let parsed = PaymentInstructions::parse(
			SAMPLE_BIP21_WITH_INVOICE_AND_LABEL,
			Network::Signet,
			&DummyHrnResolver,
			false,
		)
		.await
		.unwrap();

		assert_eq!(parsed.recipient_description(), Some("yooo"));

		let parsed = match parsed {
			PaymentInstructions::FixedAmount(parsed) => parsed,
			_ => panic!(),
		};

		let expected_amount = Amount::from_milli_sats(100_000).unwrap();

		assert_eq!(parsed.methods().len(), 2);
		assert_eq!(parsed.max_amount(), Some(expected_amount));
		assert_eq!(parsed.onchain_payment_amount(), Some(expected_amount));
		assert_eq!(parsed.ln_payment_amount(), Some(expected_amount));
		assert_eq!(parsed.recipient_description(), Some("yooo"));
		assert!(matches!(parsed.methods()[0], PaymentMethod::OnChain(_)));
		assert!(matches!(parsed.methods()[1], PaymentMethod::LightningBolt11(_)));
	}

	#[cfg(feature = "std")]
	#[tokio::test]
	async fn parse_bip_21_with_invoice_with_label() {
		assert_eq!(
			PaymentInstructions::parse(
				SAMPLE_BIP21_WITH_INVOICE_AND_LABEL,
				Network::Signet,
				&DummyHrnResolver,
				false,
			)
			.await,
			Err(ParseError::InstructionsExpired),
		);
	}

	#[cfg(feature = "http")]
	async fn test_lnurl(str: &str) {
		let resolver = http_resolver::HTTPHrnResolver::default();
		let parsed =
			PaymentInstructions::parse(str, Network::Signet, &resolver, false).await.unwrap();

		let parsed = match parsed {
			PaymentInstructions::ConfigurableAmount(parsed) => parsed,
			_ => panic!(),
		};

		assert_eq!(parsed.methods().count(), 1);
		assert_eq!(parsed.min_amt(), Some(Amount::from_milli_sats(1000).unwrap()));
		assert_eq!(parsed.max_amt(), Some(Amount::from_milli_sats(11000000000).unwrap()));
	}

	#[test]
	fn check_lnurl_urls() {
		assert!(check_lnurl_url("https://example.com/pay").is_ok());
		assert!(check_lnurl_url("HTTPS://example.com/pay").is_ok());
		assert!(check_lnurl_url("http://example.com/pay").is_err());
		assert!(check_lnurl_url("ftp://example.com/pay").is_err());
		assert!(check_lnurl_url("example.com/pay").is_err());

		assert!(check_lnurl_url("http://expyuzz4wqqyqhjn.onion/pay").is_ok());
		assert!(check_lnurl_url("http://EXPYUZZ4WQQYQHJN.ONION:8080/pay").is_ok());
		assert!(check_lnurl_url("http://.onion/pay").is_err());
		assert!(check_lnurl_url("http://example.com/expyuzz4wqqyqhjn.onion").is_err());
		assert!(check_lnurl_url("http://expyuzz4wqqyqhjn.onion@example.com/pay").is_err());

		assert!(check_lnurl_url("http://localhost:8080/pay").is_ok());
		assert!(check_lnurl_url("http://127.0.0.1/pay").is_ok());
		assert!(check_lnurl_url("http://[::1]:8080/pay").is_ok());
		assert!(check_lnurl_url("http://localhost.example.com/pay").is_err());
	}

	#[cfg(feature = "std")]
	#[tokio::test]
	async fn parse_plaintext_http_lnurl() {
		let res = PaymentInstructions::parse(
			SAMPLE_LNURL_PLAINTEXT_HTTP,
			Network::Bitcoin,
			&DummyHrnResolver,
			false,
		)
		.await;
		assert!(matches!(res, Err(ParseError::InvalidLnurl(_))), "{:?}", res);
	}

	#[cfg(feature = "std")]
	struct PlaintextCallbackHrnResolver;

	#[cfg(feature = "std")]
	impl HrnResolver for PlaintextCallbackHrnResolver {
		fn resolve_hrn<'a>(&'a self, _hrn: &'a HumanReadableName) -> HrnResolutionFuture<'a> {
			Box::pin(async {
				Ok(HrnResolution::LNURLPay {
					min_value: Amount::from_sats(1).unwrap(),
					max_value: Amount::from_sats(100).unwrap(),
					expected_description_hash: [0; 32],
					recipient_description: None,
					callback: "http://example.com/lnurl/callback".to_string(),
				})
			})
		}

		fn resolve_lnurl<'a>(&'a self, _lnurl: &'a str) -> HrnResolutionFuture<'a> {
			unreachable!();
		}

		fn resolve_lnurl_to_invoice<'a>(
			&'a self, _: String, _: Amount, _: [u8; 32],
		) -> LNURLResolutionFuture<'a> {
			unreachable!();
		}
	}

	#[cfg(feature = "std")]
	#[tokio::test]
	async fn parse_hrn_with_plaintext_http_callback() {
		let resolver = PlaintextCallbackHrnResolver;
		let hrn = "test@example.com";
		let res = PaymentInstructions::parse(hrn, Network::Bitcoin, &resolver, false).await;
		assert!(matches!(res, Err(ParseError::InvalidLnurl(_))), "{:?}", res);
	}

	#[cfg(feature = "http")]
	#[tokio::test]
	async fn parse_lnurl() {
		test_lnurl(SAMPLE_LNURL).await;
		test_lnurl(SAMPLE_LNURL_LN_PREFIX).await;
		test_lnurl(SAMPLE_LNURL_FALLBACK).await;
		test_lnurl(SAMPLE_LNURL_FALLBACK_WITH_AND).await;
		test_lnurl(SAMPLE_LNURL_FALLBACK_WITH_HASHTAG).await;
		test_lnurl(SAMPLE_LNURL_FALLBACK_WITH_BOTH).await;
	}
}
