// Prints what Node makes of the addresses of uploaded logos.
import { cases, print } from '../../../harness/vectors/cases.mts'

const { scopedBrandingUrl, unscopedBrandingUrl } = await import(`${process.cwd()}/src/lib/branding/urls.ts`)
const up = '/api/v1/settings/branding/uploads/'

for (const url of ['', 'https://cdn.example/x.png?tenant=a', '/uploads/brandingx', 'data:image/png;base64,AA==', '/uploads/branding/logo.png', `${up}logo.png`, `${up}logo.png?t=5`, `${up}logo.png?t=5&tenant=evil&scope=x&tenant=y#top`,
  `${up}logo.png?`, `${up}logo.png?a=b+c&d=%7E*-._~&e=é&f&=g&h=%zz&i=1%2B1`, `${up}logo.png#`, `${up}a%20b.png`, `${up}a b.png`, `${up}é.png`, `${up}../../x.png`, `${up}./logo.png`, `${up}logo.png?t=1;2&u="<>'`, `${up}logo.png?scope=1&t=2`])
  cases.push(['url', { url, owner: 'default', reader: 'acme' }], ['url', { url, owner: 'a&b=c', reader: 'é ~*' }])

print({ url: v => ({ scoped: scopedBrandingUrl(v.url, v.owner, v.reader), bare: unscopedBrandingUrl(v.url) }) })
