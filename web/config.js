/**
 * RedactLoop Deployment & Checkout Config
 * Swap checkout URLs once Gumroad / Polar.sh store is created.
 */
export const APP_CONFIG = {
  version: "1.0.0",
  proPriceDisplay: "$5",
  proPriceOriginal: "$19",
  // Replace with live Gumroad / Polar.sh checkout links upon account setup:
  gumroadUrl: "https://gumroad.com/",
  polarUrl: "https://polar.sh/",
  githubUrl: "https://github.com/latchlab-dev/redactloop",
  isCheckoutLive: false,
};
