//! Account and post search over the index.

use sqlx::PgPool;

/// Searches for accounts by name, username or handle, the best match first.
///
/// A match is a term found inside the name or username, or one close to a
/// word of either, by trigrams. The substring test needs nothing of the
/// text's language or the database's locale, so a name of two Korean
/// syllables, shorter than a trigram, is found as well. A term with an `@` in
/// it is the beginning of a handle.
///
/// `language` is a basic language range (RFC 4647): only accounts with a
/// post indexed in a language it matches are found.
///
/// An account nobody has confirmed within a week is not shown, whatever kept
/// it from being checked.
pub async fn accounts(
    db: &PgPool,
    term: &str,
    language: Option<&str>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<String>> {
    let term = term.replace('\0', "");
    let term = term.trim().trim_start_matches('@');
    if term.is_empty() {
        return Ok(vec![]);
    }
    sqlx::query_scalar(
        r"WITH q AS (
            SELECT t, replace(replace(replace(t, '\', '\\'), '%', '\%'), '_', '\_') AS p
              FROM (SELECT lower(normalize($1, NFKC)) AS t) n
          )
          SELECT a.uri FROM q JOIN accounts a ON
                 CASE WHEN strpos(q.t, '@') > 0 THEN a.handle_key LIKE q.p || '%'
                      ELSE a.username_key LIKE '%' || q.p || '%'
                        OR a.name_key LIKE '%' || q.p || '%'
                        OR q.t <% a.username_key OR q.t <% a.name_key END
           WHERE a.checked_at > now() - interval '7 days'
             AND ($2::text IS NULL OR $2 = '*' OR EXISTS (
                    SELECT 1 FROM posts p WHERE p.account_id = a.id
                       AND (p.language = $2 OR starts_with(p.language, $2 || '-'))))
           ORDER BY CASE WHEN q.t IN (a.username_key, a.name_key, a.handle_key) THEN 8
                         WHEN starts_with(a.username_key, q.t)
                           OR starts_with(a.name_key, q.t) THEN 4
                         WHEN strpos(a.username_key, q.t) > 0
                           OR strpos(a.name_key, q.t) > 0 THEN 2
                         ELSE 0 END
                    + GREATEST(word_similarity(q.t, a.username_key),
                               word_similarity(q.t, a.name_key)) DESC,
                 (SELECT max(published_at) FROM posts p WHERE p.account_id = a.id)
                    DESC NULLS LAST,
                 a.id
           LIMIT $3 OFFSET $4",
    )
    .bind(term)
    .bind(language.map(str::to_ascii_lowercase))
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await
}

/// Searches for posts that say `term`, whole and as it is but for case,
/// width and spacing, the newest first. That is how eunha searches the posts
/// it has, so that it finds the ones named here once it has fetched them.
///
/// Neither a post nor its author is shown when nobody has confirmed them
/// within a week.
pub async fn posts(
    db: &PgPool,
    term: &str,
    language: Option<&str>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<String>> {
    let term = term.replace('\0', "");
    let term = term.split_whitespace().collect::<Vec<_>>().join(" ");
    if term.is_empty() {
        return Ok(vec![]);
    }
    sqlx::query_scalar(
        r"SELECT p.uri FROM posts p JOIN accounts a ON a.id = p.account_id
          WHERE p.text_key LIKE '%' || replace(replace(replace(
                    lower(normalize($1, NFKC)), '\', '\\'), '%', '\%'), '_', '\_') || '%'
            AND a.indexable
            AND p.checked_at > now() - interval '7 days'
            AND a.checked_at > now() - interval '7 days'
            AND ($2::text IS NULL OR $2 = '*' OR p.language = $2
                 OR starts_with(p.language, $2 || '-'))
          ORDER BY p.published_at DESC, p.uri
          LIMIT $3 OFFSET $4",
    )
    .bind(term)
    .bind(language.map(str::to_ascii_lowercase))
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await
}
