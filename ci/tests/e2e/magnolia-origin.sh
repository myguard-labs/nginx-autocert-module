# shellcheck shell=bash
#
# Do the certificate and renewalInfo URLs still use the magnolia preset's second
# origin? Other URLs, such as newNonce, are not checked, so this does not show
# that the allowance can go. Sourced by magnolia-live.sh;
# magnolia-origin-selftest.sh covers it. The allowance is in
# ngx_autocert_acme_origin_matches (src/ngx_autocert_acme.c).

MAGNOLIA_SECOND_ORIGIN="https://insecure.exp.magnolia-ca.dev"

# Print scheme://host[:port] of an https URL, lower case, without port 443.
magnolia_url_origin() {
    local authority=${1#*://}
    authority=${authority%%[/?#]*}
    authority=${authority%:443}
    printf 'https://%s\n' "${authority,,}"
}

# Usage: magnolia_origin_check DIRECTORY_URL RENEWAL_INFO_URL [CERTIFICATE_URL...]
# RENEWAL_INFO_URL is empty when the directory advertises none. An allowance
# these URLs do not use is a warning only: the exit status is always 0.
magnolia_origin_check() {
    local directory renewal=$2 url
    directory=$(magnolia_url_origin "$1")
    shift 2
    if [ "$#" -eq 0 ]; then
        echo "::warning::second-origin allowance not checked: no certificate URL seen"
        return 0
    fi
    for url in "$@" ${renewal:+"$renewal"}; do
        url=$(magnolia_url_origin "$url")
        if [ "$url" != "$directory" ] && [ "$url" = "$MAGNOLIA_SECOND_ORIGIN" ]; then
            echo "second-origin allowance $MAGNOLIA_SECOND_ORIGIN is still needed"
            return 0
        fi
    done
    echo "::warning::second-origin allowance $MAGNOLIA_SECOND_ORIGIN is not used by" \
        "the certificate and renewalInfo URLs; other URLs such as newNonce" \
        "were not checked"
}
