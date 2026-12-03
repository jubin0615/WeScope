export class SearchComponent {
  constructor (private readonly sanitizer: DomSanitizer) {}

  show (query: string, html: string) {
    // ruleid: inject-xss
    this.searchValue = this.sanitizer.bypassSecurityTrustHtml(query)
    // ruleid: inject-xss
    this.banner = this.sanitizer.bypassSecurityTrustHtml(`<b>${html}</b>`)
    // ok: inject-xss
    this.logo = this.sanitizer.bypassSecurityTrustHtml('<img src="logo.svg">')
  }
}
