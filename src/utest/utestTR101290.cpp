//----------------------------------------------------------------------------
//
// TSDuck - The MPEG Transport Stream Toolkit
// Copyright (c) 2005-2026, Thierry Lelegard
// BSD-2-Clause license, see LICENSE.txt file or https://tsduck.io/license
//
//----------------------------------------------------------------------------
//
//  TSUnit test suite for class ts::tr101290::Analyzer
//
//----------------------------------------------------------------------------

#include "tstr101290Analyzer.h"
#include "tsOneShotPacketizer.h"
#include "tsDuckContext.h"
#include "tsPAT.h"
#include "tsPMT.h"
#include "tsunit.h"


//----------------------------------------------------------------------------
// The test fixture
//----------------------------------------------------------------------------

class TR101290Test: public tsunit::Test
{
    TSUNIT_DECLARE_TEST(PCRDiff);
    TSUNIT_DECLARE_TEST(TSIdChange);
    TSUNIT_DECLARE_TEST(TSIdChangeGap);
    TSUNIT_DECLARE_TEST(ServiceRemoved);
    TSUNIT_DECLARE_TEST(ComponentRemoved);
};

TSUNIT_REGISTER(TR101290Test);


//----------------------------------------------------------------------------
// Test case: non-regression for issue #1749
//----------------------------------------------------------------------------

// Code adapted from issue #1749.
// Feed 10 packets with PCR increments of 40 ms. Add 'step_ms' in PCR of 6th packet.
namespace {
    void StepPCR(cn::milliseconds step_ms, size_t pcr_error, size_t disc_error)
    {
        ts::DuckContext duck;
        ts::tr101290::Analyzer analyzer(duck);
        const ts::PCR increment = cn::duration_cast<ts::PCR>(cn::milliseconds(40));
        const ts::PCR step = cn::duration_cast<ts::PCR>(step_ms);
        ts::PCR clock = ts::PCR::zero();
        ts::PCR pcr_pid = ts::PCR(1'000'000);  // arbitrary value
        uint8_t cc = 0;

        ts::TSPacket pkt(ts::NullPacket);
        pkt.setPID(0x100);

        for (int i = 0; i < 10; ++i) {
            if (i == 5) {
                pcr_pid += step - increment;
            }
            pkt.setCC(cc++);
            pkt.setPCR(pcr_pid.count(), true);
            analyzer.feedPacket(clock, pkt);
            pcr_pid += increment;
            clock += increment;
        }

        ts::tr101290::Counters c;
        analyzer.getCounters(c);
        tsunit::Test::Debug() << "TR101290Test, StepPCR: step: " << ts::UString::Chrono(step_ms)
                              << ", PCR error: " << c[ts::tr101290::PCR_error]
                              << ", disc error: " << c[ts::tr101290::PCR_discontinuity_indicator_error]
                              << std::endl;

        TSUNIT_EQUAL(pcr_error, c[ts::tr101290::PCR_error]);
        TSUNIT_EQUAL(disc_error, c[ts::tr101290::PCR_discontinuity_indicator_error]);
    }
}

TSUNIT_DEFINE_TEST(PCRDiff)
{
    // [[2.3.b]] PCR_discontinuity_indicator_error: The difference between two consecutive PCR values (PCRi+1 – PCRi) is outside the range of 0...100 ms without the discontinuity_indicator set.
    // List of PCR offsets in ms are listed in comment at end of line. Errors are flagged with "*".

    StepPCR(cn::milliseconds(+40),  0, 0);  // 0 40 80 120 160 200  240 280 320 360 (regular)
    StepPCR(cn::milliseconds(+99),  0, 0);  // 0 40 80 120 160 259  299 339 379 419
    StepPCR(cn::milliseconds(+1),   0, 0);  // 0 40 80 120 160 161  201 241 281 321
    StepPCR(cn::milliseconds(-1),   1, 1);  // 0 40 80 120 160 159* 199 239 279 319
    StepPCR(cn::milliseconds(-10),  1, 1);  // 0 40 80 120 160 150* 190 230 270 310
    StepPCR(cn::milliseconds(-99),  1, 1);  // 0 40 80 120 160  61* 101 141 181 221
    StepPCR(cn::milliseconds(-101), 1, 1);  // 0 40 80 120 160  59*  99 139 179 219
    StepPCR(cn::milliseconds(+200), 1, 1);  // 0 40 80 120 160 360* 400 440 480 520
    StepPCR(cn::milliseconds(+101), 1, 1);  // 0 40 80 120 160 261* 301 341 381 421
}


//----------------------------------------------------------------------------
// Test case: transport_stream_id change in the PAT.
//----------------------------------------------------------------------------

// Simulated transport stream content: PAT, PMT's and elementary streams.
namespace {
    class FakeStream
    {
    public:
        FakeStream(ts::DuckContext& duck, ts::tr101290::Analyzer& analyzer) : _duck(duck), _analyzer(analyzer) {}

        // Define the content of the stream. Each service has one PMT PID and a list of video PID's.
        void setPAT(uint16_t ts_id, uint8_t version, const std::map<uint16_t, ts::PID>& services)
        {
            ts::PAT pat(version, true, ts_id);
            pat.pmts = services;
            setTable(ts::PID_PAT, pat);
        }
        void setPMT(ts::PID pmt_pid, uint16_t service_id, uint8_t version, const std::set<ts::PID>& video_pids)
        {
            ts::PMT pmt(version, true, service_id, ts::PID_NULL);
            for (auto pid : video_pids) {
                pmt.streams[pid].stream_type = ts::ST_MPEG2_VIDEO;
            }
            setTable(pmt_pid, pmt);
        }
        void removeTable(ts::PID pid) { _tables.erase(pid); }
        void setES(const std::set<ts::PID>& pids) { _es_pids = pids; }

        // Send all tables and one packet per elementary stream every 100 ms during 'duration'.
        void feed(cn::milliseconds duration)
        {
            const ts::PCR increment = cn::duration_cast<ts::PCR>(cn::milliseconds(100));
            const ts::PCR end = _clock + cn::duration_cast<ts::PCR>(duration);
            while (_clock < end) {
                for (const auto& it : _tables) {
                    for (const auto& pkt : it.second) {
                        send(pkt);
                    }
                }
                ts::TSPacket pkt(ts::NullPacket);
                for (auto pid : _es_pids) {
                    pkt.setPID(pid);
                    send(pkt);
                }
                _clock += increment;
            }
        }

        // Skip some time without sending anything.
        void skip(cn::milliseconds duration) { _clock += cn::duration_cast<ts::PCR>(duration); }

    private:
        ts::DuckContext& _duck;
        ts::tr101290::Analyzer& _analyzer;
        ts::PCR _clock = ts::PCR::zero();
        std::map<ts::PID, uint8_t> _cc {};
        std::map<ts::PID, ts::TSPacketVector> _tables {};
        std::set<ts::PID> _es_pids {};

        void setTable(ts::PID pid, const ts::AbstractTable& table)
        {
            ts::OneShotPacketizer pzer(_duck, pid);
            pzer.addTable(_duck, table);
            pzer.getPackets(_tables[pid]);
        }
        void send(ts::TSPacket pkt)
        {
            uint8_t& cc(_cc[pkt.getPID()]);
            pkt.setCC(cc);
            cc = (cc + 1) & ts::CC_MASK;
            _analyzer.feedPacket(_clock, pkt);
        }
    };
}

TSUNIT_DEFINE_TEST(TSIdChange)
{
    // The PAT switches from TS id 1 to TS id 2. The PAT of TS id 1 is no longer expected
    // and must not raise PAT_error_2 (1.3.a/1) on each report.
    ts::DuckContext duck;
    ts::tr101290::Analyzer analyzer(duck);
    FakeStream ts(duck, analyzer);
    ts::tr101290::Counters c;

    ts.setPAT(1, 0, {{1, 0x100}});
    ts.feed(cn::seconds(2));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PAT_error_2]);

    ts.setPAT(2, 0, {{1, 0x100}});
    ts.feed(cn::seconds(2));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PAT_error_2]);

    // Switch back to TS id 1.
    ts.setPAT(1, 0, {{1, 0x100}});
    ts.feed(cn::seconds(2));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PAT_error_2]);
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PAT_error_2]);
}

TSUNIT_DEFINE_TEST(TSIdChangeGap)
{
    // TR 101 290 checks the PAT repetition on PID 0, regardless of the TS id.
    // A gap in the PAT during a TS id change must be reported.
    ts::DuckContext duck;
    ts::tr101290::Analyzer analyzer(duck);
    FakeStream ts(duck, analyzer);
    ts::tr101290::Counters c;

    ts.setPAT(1, 0, {{1, 0x100}});
    ts.feed(cn::seconds(2));
    ts.skip(cn::milliseconds(800));
    ts.setPAT(2, 0, {{1, 0x100}});
    ts.feed(cn::seconds(2));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(1), c[ts::tr101290::PAT_error_2]);

    // The gap is reported once only.
    ts.feed(cn::seconds(2));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PAT_error_2]);
}


//----------------------------------------------------------------------------
// Test case: service removed from the PAT.
//----------------------------------------------------------------------------

TSUNIT_DEFINE_TEST(ServiceRemoved)
{
    // The PMT of a service which is no longer in the PAT is no longer expected.
    ts::DuckContext duck;
    ts::tr101290::Analyzer analyzer(duck);
    FakeStream ts(duck, analyzer);
    ts::tr101290::Counters c;

    ts.setPAT(1, 0, {{1, 0x100}, {2, 0x200}});
    ts.setPMT(0x100, 1, 0, {0x101});
    ts.setPMT(0x200, 2, 0, {0x201});
    ts.setES({0x101, 0x201});
    ts.feed(cn::seconds(2));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PMT_error_2]);

    // Remove service 2.
    ts.setPAT(1, 1, {{1, 0x100}});
    ts.removeTable(0x200);
    ts.setES({0x101});
    ts.feed(cn::seconds(6));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PMT_error]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PMT_error_2]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PID_error]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::Unreferenced_PID]);

    // Switch to another TS with another service, then back to the first one, with the same PAT versions.
    ts.setPAT(2, 0, {{3, 0x300}});
    ts.removeTable(0x100);
    ts.setPMT(0x300, 3, 0, {0x301});
    ts.setES({0x301});
    ts.feed(cn::seconds(6));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PMT_error_2]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PID_error]);

    ts.setPAT(1, 1, {{1, 0x100}});
    ts.removeTable(0x300);
    ts.setPMT(0x100, 1, 0, {0x101});
    ts.setES({0x101});
    ts.feed(cn::seconds(6));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PMT_error_2]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PID_error]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::Unreferenced_PID]);
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PMT_error_2]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PID_error]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::Unreferenced_PID]);
}


//----------------------------------------------------------------------------
// Test case: component removed from a PMT.
//----------------------------------------------------------------------------

TSUNIT_DEFINE_TEST(ComponentRemoved)
{
    // A PID which is no longer in the PMT is no longer subject to PID_error.
    ts::DuckContext duck;
    ts::tr101290::Analyzer analyzer(duck);
    FakeStream ts(duck, analyzer);
    ts::tr101290::Counters c;

    ts.setPAT(1, 0, {{1, 0x100}});
    ts.setPMT(0x100, 1, 0, {0x101, 0x102});
    ts.setES({0x101, 0x102});
    ts.feed(cn::seconds(2));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PID_error]);

    // Remove PID 0x102.
    ts.setPMT(0x100, 1, 1, {0x101});
    ts.setES({0x101});
    ts.feed(cn::seconds(6));
    analyzer.getCountersRestart(c);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::PID_error]);
    TSUNIT_EQUAL(size_t(0), c[ts::tr101290::Unreferenced_PID]);

    // A referenced PID which disappears is still reported.
    ts.setES({});
    ts.feed(cn::seconds(6));
    analyzer.getCountersRestart(c);
    TSUNIT_ASSERT(c[ts::tr101290::PID_error] > 0);
}
