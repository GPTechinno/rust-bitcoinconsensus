// Verifies every input of a transaction in one call: the transaction deserialized once, and its
// signature hashes' precomputed data (BIP 143, BIP 341) computed once, where the per-input calls
// of bitcoinconsensus.h do both for each input.

#include <script/bitcoinconsensus.h>

#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <version.h>

#include <cstring>
#include <ios>
#include <string>
#include <vector>

namespace {

/** Deserializes a single CTransaction from a buffer (as bitcoinconsensus.cpp does). */
class TxInputStream
{
public:
    TxInputStream(int nVersionIn, const unsigned char* txTo, size_t txToLen) :
        m_version(nVersionIn),
        m_data(txTo),
        m_remaining(txToLen)
    {}

    void read(Span<std::byte> dst)
    {
        if (dst.size() > m_remaining) {
            throw std::ios_base::failure(std::string(__func__) + ": end of data");
        }
        if (dst.data() == nullptr || m_data == nullptr) {
            throw std::ios_base::failure(std::string(__func__) + ": bad buffer");
        }
        memcpy(dst.data(), m_data, dst.size());
        m_remaining -= dst.size();
        m_data += dst.size();
    }

    template <typename T>
    TxInputStream& operator>>(T&& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }

    int GetVersion() const { return m_version; }

private:
    const int m_version;
    const unsigned char* m_data;
    size_t m_remaining;
};

int fail(bitcoinconsensus_error* err, bitcoinconsensus_error error)
{
    if (err) *err = error;
    return 0;
}

} // namespace

/** Verifies the script of every input of txTo, whose spent outputs are spentOutputs (one per
 *  input, in order), under flags. Returns 1 if they all pass. Otherwise returns 0 with err set:
 *  bitcoinconsensus_ERR_OK and failedInput the first input whose script fails, or the reason the
 *  transaction or its spent outputs are not usable. */
extern "C" int bitcoinconsensus_verify_transaction(const unsigned char* txTo, unsigned int txToLen,
                                                   const UTXO* spentOutputs, unsigned int spentOutputsLen,
                                                   unsigned int flags, unsigned int* failedInput,
                                                   bitcoinconsensus_error* err)
{
    if ((flags & ~bitcoinconsensus_SCRIPT_FLAGS_VERIFY_ALL) != 0) {
        return fail(err, bitcoinconsensus_ERR_INVALID_FLAGS);
    }
    try {
        TxInputStream stream(PROTOCOL_VERSION, txTo, txToLen);
        CTransaction tx(deserialize, stream);
        if (spentOutputs == nullptr || spentOutputsLen != tx.vin.size()) {
            return fail(err, bitcoinconsensus_ERR_SPENT_OUTPUTS_MISMATCH);
        }
        if (GetSerializeSize(tx, PROTOCOL_VERSION) != txToLen) {
            return fail(err, bitcoinconsensus_ERR_TX_SIZE_MISMATCH);
        }

        std::vector<CTxOut> spent;
        spent.reserve(spentOutputsLen);
        for (unsigned int i = 0; i < spentOutputsLen; i++) {
            const UTXO& utxo = spentOutputs[i];
            spent.emplace_back(CAmount{utxo.value},
                               CScript(utxo.scriptPubKey, utxo.scriptPubKey + utxo.scriptPubKeySize));
        }

        // Regardless of the verification result, the transaction did not error.
        fail(err, bitcoinconsensus_ERR_OK);

        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::move(spent));
        for (unsigned int i = 0; i < tx.vin.size(); i++) {
            const CTxOut& prev = txdata.m_spent_outputs[i];
            if (!VerifyScript(tx.vin[i].scriptSig, prev.scriptPubKey, &tx.vin[i].scriptWitness, flags,
                              TransactionSignatureChecker(&tx, i, prev.nValue, txdata, MissingDataBehavior::FAIL),
                              nullptr)) {
                if (failedInput) *failedInput = i;
                return 0;
            }
        }
        return 1;
    } catch (const std::exception&) {
        return fail(err, bitcoinconsensus_ERR_TX_DESERIALIZE);
    }
}
