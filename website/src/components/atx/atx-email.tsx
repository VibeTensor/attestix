// Cloudflare Email Obfuscation on the attestix.io zone rewrites every address it finds in the
// served HTML, and its decoder restores the text as extra text nodes, so hydration of the
// legal pages failed with React error #418. An element between the local part and the domain
// keeps the address out of Cloudflare's matcher while it still reads and copies normally.
export function AtxEmail({ address = "info@vibetensor.com" }: { address?: string }) {
  const at = address.indexOf("@");
  return (
    <a href={`mailto:${address}`}>
      {address.slice(0, at)}
      <span>@</span>
      {address.slice(at + 1)}
    </a>
  );
}
