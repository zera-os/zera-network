#include "validator.pb.h"
#include <google/protobuf/unknown_field_set.h>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

std::string legacy_fee_address()
{
    // sc_fee_address from the original block 891, BaseTXN wire field 14.
    // Its raw bytes are not a serialized FeePayer message.
    return std::string("\x8c\x4d\xb6\x29\x7e\x37\xc1\xf0"
                       "\x8b\x75\x98\xc7\xf0\x6f\xac\x5b"
                       "\x85\x98\x0e\x75\xb0\xf3\x3c\xd6"
                       "\x8b\xac\x45\x22\x9a\x40\xd7\x6e", 32);
}

zera_validator::Block legacy_block()
{
    zera_validator::Block block;
    block.mutable_block_header()->set_block_height(891);
    auto* coin = block.mutable_transactions()->add_coin_txns();
    auto* base = coin->mutable_base();
    base->set_fee_id("$ZRA+0000");
    base->set_fee_amount("24015000");
    base->mutable_public_key()->set_smart_contract_auth("sc_staking_proxy_1");
    base->GetReflection()->MutableUnknownFields(base)->AddLengthDelimited(14, legacy_fee_address());
    coin->set_contract_id("$ZRA+0000");
    coin->add_input_transfers()->set_amount("20548002739737");
    coin->add_output_transfers()->set_amount("821917808220");
    block.mutable_transactions()->add_smart_contract_executes()->set_function("execute");
    block.mutable_transactions()->add_txn_fees_and_status()->set_gas(357442);
    return block;
}

void check_legacy(const zera_validator::Block& block)
{
    require(block.transactions().coin_txns_size() == 1, "missing historical coin txn");
    const auto& coin = block.transactions().coin_txns(0);
    require(!coin.base().has_fee_payer(), "historical bytes interpreted as a fee payer");
    require(coin.contract_id() == "$ZRA+0000", "coin fields after BaseTXN were lost");
    require(coin.input_transfers_size() == 1 && coin.output_transfers_size() == 1,
            "transfer fields were lost");
    require(block.transactions().smart_contract_executes_size() == 1 &&
            block.transactions().txn_fees_and_status_size() == 1,
            "transactions after the historical coin txn were lost");
    const auto& unknown = coin.base().GetReflection()->GetUnknownFields(coin.base());
    require(unknown.field_count() == 1 && unknown.field(0).number() == 14 &&
            unknown.field(0).type() == google::protobuf::UnknownField::TYPE_LENGTH_DELIMITED &&
            unknown.field(0).length_delimited() == legacy_fee_address(),
            "historical field 14 was not preserved exactly");
}
}

int main()
{
    try {
        const auto original = legacy_block();
        const auto bytes = original.SerializeAsString();
        zera_validator::Block parsed;
        require(parsed.ParseFromString(bytes), "cannot parse block with historical sc_fee_address tag 14");
        check_legacy(parsed);
        require(parsed.SerializeAsString() == bytes, "historical block wire bytes changed");
        std::cout << "PASS: historical field 14 parses and round-trips without loss\n";

        const auto* descriptor = zera_txn::BaseTXN::descriptor();
        require(descriptor->IsReservedNumber(14) && descriptor->IsReservedName("sc_fee_address"),
                "historical field number/name must remain reserved");
        require(descriptor->FindFieldByName("fee_payer")->number() == 15,
                "fee payer must use the new wire tag 15");
        zera_txn::BaseTXN sponsored;
        sponsored.mutable_fee_payer()->mutable_public_key()->set_single("dummy-sponsor");
        sponsored.mutable_fee_payer()->set_signature("dummy-signature");
        sponsored.mutable_fee_payer()->set_nonce(17);
        zera_txn::BaseTXN parsed_sponsor;
        require(parsed_sponsor.ParseFromString(sponsored.SerializeAsString()) &&
                parsed_sponsor.has_fee_payer() && parsed_sponsor.fee_payer().nonce() == 17 &&
                parsed_sponsor.SerializeAsString() == sponsored.SerializeAsString(),
                "new sponsored transaction does not round-trip");
        std::cout << "PASS: fee payer uses tag 15 and round-trips\n";

        zera_validator::BlockBatch batch;
        for (int height = 0; height < 3000; ++height) {
            auto* block = batch.add_blocks();
            if (height == 891) block->CopyFrom(original);
            block->mutable_block_header()->set_block_height(height);
            // Database reads parse each block before constructing the batch.
            zera_validator::Block stored;
            require(stored.ParseFromString(block->SerializeAsString()), "individual block parse failed");
        }
        zera_validator::BlockBatch parsed_batch;
        const auto batch_bytes = batch.SerializeAsString();
        require(parsed_batch.ParseFromString(batch_bytes) && parsed_batch.blocks_size() == 3000,
                "3,000-block batch failed to parse");
        check_legacy(parsed_batch.blocks(891));
        require(parsed_batch.blocks(2999).block_header().block_height() == 2999 &&
                parsed_batch.SerializeAsString() == batch_bytes,
                "batch tail or historical wire data changed");
        std::cout << "PASS: 3,000-block batch including legacy block 891 parses completely\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
