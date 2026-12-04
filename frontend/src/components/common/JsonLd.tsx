/**
 * Serialises one schema.org node for a `<script type="application/ld+json">`
 * data block. JSON.stringify leaves `<` as it is, so a value containing
 * `</script>` would end the block and the rest would be parsed as HTML. Every
 * `<` is written as the JSON escape `<`, which parses back to the same
 * character.
 */
export function serializeJsonLd(schema: object): string {
  return JSON.stringify(schema).replace(/</g, '\\u003c')
}

/** Renders each schema.org node as its own JSON-LD data block. */
export function JsonLd({ schemas }: { schemas: readonly object[] }) {
  return (
    <>
      {schemas.map((schema, index) => (
        <script key={index} type="application/ld+json">
          {serializeJsonLd(schema)}
        </script>
      ))}
    </>
  )
}
