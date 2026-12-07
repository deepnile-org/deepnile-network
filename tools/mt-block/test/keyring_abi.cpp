// keyring_abi: test_keyring.sh's KR9 (link-security-spec 9e, round 377). mt-id.h declares the few parts of libsecret it
// loads at run time; this file is compiled against libsecret's own headers (libsecret-1-dev), and the build fails when a
// declaration differs: the structures' sizes and fields' offsets, the flag's value, the functions' types.
#include <libsecret/secret.h>
#include <cstddef>
#include <cstdio>
#include <type_traits>
#include "mt-id.h"
namespace s = mtid::ss;
static_assert(sizeof(s::SchemaAttr) == sizeof(SecretSchemaAttribute) && offsetof(s::SchemaAttr, type) == offsetof(SecretSchemaAttribute, type), "SecretSchemaAttribute");
static_assert(sizeof(s::Schema) == sizeof(SecretSchema), "SecretSchema's size");
static_assert(offsetof(s::Schema, flags) == offsetof(SecretSchema, flags) && offsetof(s::Schema, attributes) == offsetof(SecretSchema, attributes), "SecretSchema's fields");
static_assert(offsetof(s::Schema, reserved) == offsetof(SecretSchema, reserved) && offsetof(s::Schema, reserved7) == offsetof(SecretSchema, reserved7), "SecretSchema's tail");
static_assert(sizeof(s::Error) == sizeof(GError) && offsetof(s::Error, code) == offsetof(GError, code) && offsetof(s::Error, message) == offsetof(GError, message), "GError");
static_assert(sizeof(s::List) == sizeof(GList) && offsetof(s::List, next) == offsetof(GList, next) && offsetof(s::List, prev) == offsetof(GList, prev), "GList");
static_assert((int) s::SEARCH_LOAD_SECRETS == (int) SECRET_SEARCH_LOAD_SECRETS && SECRET_SCHEMA_ATTRIBUTE_STRING == 0 && SECRET_SCHEMA_NONE == 0, "the flags");
static_assert(sizeof(SecretSearchFlags) == sizeof(int) && sizeof(SecretSchemaFlags) == sizeof(int) && sizeof(gboolean) == sizeof(int), "an enum and gboolean as int");
// the functions as libsecret declares them, so mt-id.h's pointer types (int for the enum and gboolean, void * for the
// objects) call them with the same arguments
static_assert(std::is_same<decltype(&secret_password_search_sync), GList * (*)(const SecretSchema *, SecretSearchFlags, GCancellable *, GError **, ...)>::value, "search");
static_assert(std::is_same<decltype(&secret_password_store_sync), gboolean (*)(const SecretSchema *, const gchar *, const gchar *, const gchar *, GCancellable *, GError **, ...)>::value, "store");
static_assert(std::is_same<decltype(&secret_password_clear_sync), gboolean (*)(const SecretSchema *, GCancellable *, GError **, ...)>::value, "clear");
static_assert(std::is_same<decltype(&secret_retrievable_retrieve_secret_sync), SecretValue * (*)(SecretRetrievable *, GCancellable *, GError **)>::value, "retrieve");
static_assert(std::is_same<decltype(&secret_value_get_text), const gchar * (*)(SecretValue *)>::value, "get_text");
static_assert(std::is_same<decltype(&secret_value_unref), void (*)(gpointer)>::value, "value_unref");
static_assert(std::is_same<decltype(&secret_item_get_locked), gboolean (*)(SecretItem *)>::value, "get_locked");
int main() { printf("KR9 ok: mt-id.h's libsecret declarations match libsecret %d.%d.%d's headers\n", SECRET_MAJOR_VERSION, SECRET_MINOR_VERSION, SECRET_MICRO_VERSION); return 0; }
